"""Test optional HTTP/2, QUIC, and SSH adapter availability."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from pproxy import server
from pproxy.h2 import ProxyH2
from pproxy.quic import ProxyH3, ProxyQUIC
from pproxy.runtime import OptionalAdapter, require_optional_adapter
from pproxy.ssh import ProxySSH
from pproxy.transport.private import quic_is_closing, quic_protocol


class OptionalAdapterTests(unittest.TestCase):
    def test_optional_adapters_implement_the_lifecycle_contract(self):
        expected = {
            ProxyH2: ('h2', 'h2', False),
            ProxyQUIC: ('quic', 'aioquic', True),
            ProxyH3: ('h3', 'aioquic', True),
            ProxySSH: ('ssh', 'asyncssh', False),
        }

        for adapter_class, (name, dependency, datagrams) in expected.items():
            with self.subTest(adapter=adapter_class.__name__):
                adapter = adapter_class.__new__(adapter_class)
                self.assertIsInstance(adapter, OptionalAdapter)
                self.assertIs(require_optional_adapter(adapter), adapter)
                self.assertEqual(adapter.adapter_capabilities.name, name)
                self.assertEqual(adapter.adapter_capabilities.dependency, dependency)
                self.assertEqual(adapter.adapter_capabilities.supports_datagrams, datagrams)
                self.assertTrue(adapter.adapter_capabilities.supports_streams)
                self.assertTrue(adapter.adapter_capabilities.multiplexed)
                self.assertTrue(adapter.adapter_capabilities.owns_shared_session)

    def test_contract_validation_rejects_incomplete_objects(self):
        with self.assertRaises(TypeError):
            require_optional_adapter(object())

        class InvalidCapabilities:
            adapter_capabilities = object()

            def close(self):
                return None

            async def wait_closed(self):
                return None

            async def aclose(self):
                return None

            async def wait_open_connection(self, _host, _port, _local_addr, _family):
                return None, None

        with self.assertRaises(TypeError):
            require_optional_adapter(InvalidCapabilities())

    def test_h2_adapter_keeps_server_compatibility_alias(self):
        self.assertIs(server.ProxyH2, ProxyH2)

    def test_ssh_adapter_keeps_server_compatibility_alias(self):
        self.assertIs(server.ProxySSH, ProxySSH)

    def test_quic_adapters_keep_server_compatibility_aliases(self):
        self.assertIs(server.ProxyQUIC, ProxyQUIC)
        self.assertIs(server.ProxyH3, ProxyH3)

    def test_quic_protocol_supports_old_and_new_aioquic_transports(self):
        expected_protocol = object()
        transports = (
            SimpleNamespace(protocol=expected_protocol),
            SimpleNamespace(_protocol=expected_protocol),
        )

        for transport in transports:
            with self.subTest(transport=transport):
                writer = SimpleNamespace(transport=transport)
                self.assertIs(quic_protocol(writer), expected_protocol)

        legacy_writer = SimpleNamespace(
            _transport=SimpleNamespace(protocol=expected_protocol)
        )
        self.assertIs(quic_protocol(legacy_writer), expected_protocol)

    def test_quic_is_closing_checks_connection_state(self):
        class Connection:
            def is_closing(self):
                return True

        protocol = SimpleNamespace(quic_connection=Connection())
        self.assertTrue(quic_is_closing(protocol))

    def test_quic_is_closing_falls_back_to_legacy_closed_event(self):
        protocol = SimpleNamespace(
            _quic=SimpleNamespace(),
            _closed=SimpleNamespace(is_set=lambda: True),
        )
        self.assertTrue(quic_is_closing(protocol))


class QuicStreamCreationTests(unittest.IsolatedAsyncioTestCase):
    async def test_open_connection_uses_public_stream_factory(self):
        reader = object()
        writer = object()
        connection = SimpleNamespace(
            create_stream=AsyncMock(return_value=(reader, writer))
        )
        proxy = ProxyQUIC.__new__(ProxyQUIC)
        proxy.wait_quic_connection = AsyncMock(return_value=connection)
        proxy.patch_writer = Mock()

        self.assertEqual(await proxy.wait_open_connection(), (reader, writer))

        connection.create_stream.assert_awaited_once_with()
        proxy.patch_writer.assert_called_once_with(writer, connection)


if __name__ == "__main__":
    unittest.main()
