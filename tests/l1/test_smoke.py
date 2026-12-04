import unittest

from harness import Topology, collect


class RoutedTopologyTests(unittest.TestCase):
    """The fixture itself: client -> LOHA namespace -> backend, no LOHA rules loaded."""

    def test_client_reaches_backend_through_the_loha_namespace(self):
        topology = Topology(self)
        client, loha, backend = (topology.netns(role) for role in ("client", "loha", "backend"))
        topology.make_router(loha)
        topology.link(client, "198.51.100.2/24", loha, "198.51.100.1/24")
        topology.link(loha, "192.0.2.1/24", backend, "192.0.2.2/24")
        topology.ip(client, "route", "add", "default", "via", "198.51.100.1")
        topology.ip(backend, "route", "add", "default", "via", "192.0.2.1")

        server = topology.serve(backend, 8080)
        self.assertEqual(topology.connect(client, "192.0.2.2", 8080), "echo:ping")
        self.assertEqual(collect(server), "198.51.100.2")


if __name__ == "__main__":
    unittest.main()
