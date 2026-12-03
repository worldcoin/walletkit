"""The host side of the bus: one port, typed clients, and handlers.

This is everything a host language needs. It stands in for the Swift and
Kotlin ports; nothing in it is specific to Python except ctypes.
"""

import asyncio
import ctypes
import itertools
import logging
import os
from dataclasses import dataclass

from google.protobuf import message_factory

from worldid.bus.v1 import bus_pb2, router_pb2

log = logging.getLogger("kitbus")

ROUTER = "router"
_SINK = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t)


class BusError(Exception):
    def __init__(self, code, message, retryable=False, upstream=None):
        super().__init__(f"{bus_pb2.Code.Name(code)}: {message}")
        self.code = code
        self.message = message
        self.retryable = retryable
        self.upstream = upstream

    def to_proto(self):
        error = bus_pb2.Error(code=self.code, message=self.message, retryable=self.retryable)
        if self.upstream is not None:
            error.upstream.CopyFrom(self.upstream)
        return error

    @classmethod
    def from_proto(cls, error):
        upstream = error.upstream if error.HasField("upstream") else None
        return cls(error.code, error.message, error.retryable, upstream)


@dataclass(frozen=True)
class Call:
    """What a handler knows about the request it is serving."""

    sender: str
    trace_id: bytes
    deadline_ms: int


class Client:
    """Typed access to one service at one party, built from its descriptor."""

    def __init__(self, port, to, service):
        self._port = port
        self._to = to
        self._service = service

    def __getattr__(self, name):
        method = self._service.methods_by_name.get(name)
        if method is None:
            raise AttributeError(f"{self._service.full_name} has no method {name}")

        async def call(request, *, trace_id=None, timeout=5.0):
            return await self._port.call(self._to, method, request, trace_id=trace_id, timeout=timeout)

        return call


class Port:
    def __init__(self, library_path):
        self._library = ctypes.CDLL(library_path)
        self._library.kitbus_start.argtypes = [_SINK]
        self._library.kitbus_start.restype = ctypes.c_int
        self._library.kitbus_send.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        self._library.kitbus_send.restype = ctypes.c_int
        self._loop = None
        self._sink = _SINK(self._on_frame)
        self._ids = itertools.count(1)
        self._pending = {}
        self._handlers = {}
        self._tasks = set()

    def start(self):
        self._loop = asyncio.get_running_loop()
        status = self._library.kitbus_start(self._sink)
        if status != 0:
            raise RuntimeError(f"the bundle failed to start (status {status})")

    def client(self, to, service):
        return Client(self, to, service)

    def serve(self, party, service, implementation):
        """Serves `implementation` as `service` at `party`. Takes effect for
        the router once `register` has run."""
        self._handlers[(party, service.full_name)] = (service, implementation)

    async def register(self):
        services = [router_pb2.ServiceRef(party=party, service=name) for party, name in self._handlers]
        router = self.client(ROUTER, router_pb2.DESCRIPTOR.services_by_name["RouterService"])
        await router.RegisterServices(router_pb2.RegisterServicesRequest(services=services))

    async def call(self, to, method, request, *, trace_id=None, timeout=5.0):
        request_id = next(self._ids)
        future = self._loop.create_future()
        self._pending[request_id] = future
        envelope = bus_pb2.Envelope(
            id=request_id,
            to=to,
            trace_id=trace_id or os.urandom(16),
            request=bus_pb2.Request(
                method=f"{method.containing_service.full_name}/{method.name}",
                payload=request.SerializeToString(),
                deadline_ms=int(timeout * 1000),
            ),
        )
        try:
            self._send(envelope)
            response = await asyncio.wait_for(future, timeout)
        except asyncio.TimeoutError:
            raise BusError(bus_pb2.CODE_DEADLINE_EXCEEDED, f"{method.full_name} did not answer in time", True) from None
        finally:
            self._pending.pop(request_id, None)
        if response.HasField("error"):
            raise BusError.from_proto(response.error)
        return message_factory.GetMessageClass(method.output_type).FromString(response.payload)

    def _send(self, envelope):
        frame = envelope.SerializeToString()
        status = self._library.kitbus_send(frame, len(frame))
        if status < 0:
            raise RuntimeError(f"the bundle is not running (status {status})")
        if status > 0:
            raise BusError(status, "the router rejected the frame")

    def _on_frame(self, data, length):
        # Called on a Rust runtime thread. Copy the bytes and leave.
        frame = ctypes.string_at(data, length)
        self._loop.call_soon_threadsafe(self._receive, frame)

    def _receive(self, frame):
        envelope = bus_pb2.Envelope.FromString(frame)
        if envelope.HasField("response"):
            future = self._pending.get(envelope.id)
            if future is None or future.done():
                log.warning("dropping a response nobody waits for (id %d)", envelope.id)
                return
            future.set_result(envelope.response)
        elif envelope.HasField("request"):
            task = self._loop.create_task(self._serve(envelope))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        else:
            log.warning("dropping an envelope with neither a request nor a response")

    async def _serve(self, envelope):
        response = bus_pb2.Response()
        try:
            response.payload = await self._dispatch(envelope)
        except BusError as error:
            log.warning("%s failed: %s", envelope.request.method, error)
            response.error.CopyFrom(error.to_proto())
        except Exception:
            log.exception("%s raised", envelope.request.method)
            response.error.CopyFrom(BusError(bus_pb2.CODE_INTERNAL, "the handler raised").to_proto())
        self._send(bus_pb2.Envelope(id=envelope.id, to=envelope.to, trace_id=envelope.trace_id, response=response))

    async def _dispatch(self, envelope):
        service_name, _, method_name = envelope.request.method.partition("/")
        registered = self._handlers.get((envelope.to, service_name))
        if registered is None:
            raise BusError(bus_pb2.CODE_UNAVAILABLE, f"{service_name} is not served at {envelope.to}", True)
        service, implementation = registered
        method = service.methods_by_name.get(method_name)
        handler = getattr(implementation, method_name, None)
        if method is None or handler is None:
            raise BusError(bus_pb2.CODE_UNIMPLEMENTED, envelope.request.method)
        request = message_factory.GetMessageClass(method.input_type).FromString(envelope.request.payload)
        call = Call(sender=envelope.__getattribute__("from"), trace_id=envelope.trace_id, deadline_ms=envelope.request.deadline_ms)
        result = await handler(request, call)
        return result.SerializeToString()
