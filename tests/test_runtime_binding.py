import unittest
from unittest import mock

from loha import runtime_binding
from loha.exceptions import ApplyError, ConfigValidationError, ExternalInterfaceError
from loha.runtime_binding import (
    C9_REMEDY,
    describe_binding_status,
    materialize_toggle_shortcut,
    resolve_runtime_binding,
    sync_runtime_binding_state,
    sync_toggle_shortcut_state,
    runtime_binding_summary_lines,
    runtime_binding_doctor_results,
    listen_local_check_warnings,
    listener_conflicts,
    runtime_binding_persist_notices,
)
from loha.config import recommended_config
from loha.models import PortSpec
from loha.system import SystemAdapter
from nft_fixtures import LocalRoutesFromInterfaces


class FakeAdapter(LocalRoutesFromInterfaces, SystemAdapter):
    def command_exists(self, name: str) -> bool:
        return True

    def run(self, argv, *, input_text: str = "", check: bool = True):
        raise AssertionError("not used")

    def default_ipv4_ifaces(self):
        return ("eth0",)

    def list_interfaces(self):
        return ("lo", "eth0", "eth1")

    def global_ipv4s(self, interface: str):
        return {
            "eth0": ("203.0.113.10", "203.0.113.11"),
            "eth1": ("198.51.100.20",),
        }.get(interface, ())

    def ipv4_networks(self, interface: str):
        return ()

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        raise AssertionError("not used")

    def scan_listeners(self):
        return set()


class UnreadableAdapter(FakeAdapter):
    def global_ipv4s(self, interface: str):
        raise ApplyError("Missing 'ip' command; cannot probe interface addresses")


class MultiRouteAdapter(FakeAdapter):
    def default_ipv4_ifaces(self):
        return ("eth0", "eth2")


class RuntimeBindingTests(unittest.TestCase):
    def test_materialize_toggle_shortcut_maps_auto_to_recommended_value(self):
        self.assertEqual("on", materialize_toggle_shortcut("auto", "on"))
        self.assertEqual("on", materialize_toggle_shortcut("", "on"))
        self.assertEqual("off", materialize_toggle_shortcut("no", "on"))

    def test_sync_toggle_shortcut_state_flushes_toggle_autos(self):
        updated = sync_toggle_shortcut_state(
            {
                "ENABLE_HAIRPIN": "auto",
                "ENABLE_WAN_TO_WAN": "auto",
                "ENABLE_TCPMSS_CLAMP": "auto",
            }
        )
        self.assertEqual("on", updated["ENABLE_HAIRPIN"])
        self.assertEqual("off", updated["ENABLE_WAN_TO_WAN"])
        self.assertEqual("off", updated["ENABLE_TCPMSS_CLAMP"])

    def test_materializes_auto_shortcuts_without_persisting_auto(self):
        values = resolve_runtime_binding(
            {
                "EXTERNAL_IFS": "auto",
                "LISTEN_IPS": "auto",
                "DEFAULT_SNAT_IP": "",
            },
            FakeAdapter(),
        ).values
        self.assertEqual("eth0", values["EXTERNAL_IFS"])
        self.assertEqual("203.0.113.10,203.0.113.11", values["LISTEN_IPS"])
        self.assertEqual("203.0.113.10", values["DEFAULT_SNAT_IP"])
        self.assertNotEqual("auto", values["EXTERNAL_IFS"])
        self.assertNotEqual("auto", values["LISTEN_IPS"])

    def test_sync_runtime_binding_state_materializes_shortcuts_and_returns_notices(self):
        state, notices = sync_runtime_binding_state(
            {
                "EXTERNAL_IFS": "auto",
                "LISTEN_IPS": "auto",
                "DEFAULT_SNAT_IP": "",
            },
            FakeAdapter(),
            only_if_shortcuts=True,
            local_check=None,
        )
        self.assertEqual("eth0", state["EXTERNAL_IFS"])
        self.assertEqual("203.0.113.10,203.0.113.11", state["LISTEN_IPS"])
        self.assertEqual(2, len(notices))

    def test_sync_runtime_binding_state_skips_when_shortcuts_not_present(self):
        state = {
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "203.0.113.10",
            "DEFAULT_SNAT_IP": "203.0.113.10",
        }
        updated, notices = sync_runtime_binding_state(state, FakeAdapter(), only_if_shortcuts=True, local_check=None)
        self.assertEqual(state, updated)
        self.assertEqual((), notices)

    def test_rejects_multi_external_binding_as_out_of_scope(self):
        with self.assertRaises(ApplyError) as ctx:
            resolve_runtime_binding(
                {
                    "EXTERNAL_IFS": "eth0,eth1",
                    "LISTEN_IPS": "203.0.113.10,198.51.100.20",
                    "DEFAULT_SNAT_IP": "203.0.113.10",
                },
                FakeAdapter(),
            )
        self.assertIn("single-external product boundary", str(ctx.exception))

    def test_auto_refuses_a_probed_interface_name_it_would_not_accept_as_configured(self):
        class OddRouteAdapter(FakeAdapter):
            def default_ipv4_ifaces(self):
                return ("all",)

        with self.assertRaises(ConfigValidationError):
            resolve_runtime_binding({"EXTERNAL_IFS": "auto", "LISTEN_IPS": "auto", "DEFAULT_SNAT_IP": ""}, OddRouteAdapter())

    def test_a_listen_address_not_on_this_host_is_saved_with_a_warning_of_either_outcome(self):
        state = {
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "203.0.113.10,198.51.100.99",
            "DEFAULT_SNAT_IP": "203.0.113.10",
        }
        updated, notices = sync_runtime_binding_state(state, FakeAdapter(), local_check=None)
        self.assertEqual(state, updated)
        # Saving loads nothing, so the warning cannot say which way the next load goes.
        self.assertEqual(
            ["WARNING: LISTEN_IPS not on this host yet: 198.51.100.99; their mappings forward once the address "
             "is added to this host, without a reload. Until then traffic to them is redirected to the backends "
             "only where the kernel lacks C9, the nftables fib match; loha doctor says which applies"],
            [notice.render() for notice in notices],
        )
        # An address on another interface of this host is local: the table's check consults all of them.
        on_eth1 = {**state, "LISTEN_IPS": "203.0.113.10,198.51.100.20"}
        self.assertEqual((), sync_runtime_binding_state(on_eth1, FakeAdapter(), local_check=None)[1])

    def test_a_listen_address_is_this_host_s_when_the_local_routing_table_holds_it(self):
        class LocalRoutes(FakeAdapter):
            def local_ipv4_networks(self):
                return ("127.0.0.0/8", "203.0.113.10", "192.0.2.0/24")

        state = {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10,192.0.2.7,198.51.100.20"}
        # An address on lo and a local route to a whole prefix count; the address only eth1 has here does not.
        missing, warnings = runtime_binding.missing_listen_ips(state, LocalRoutes(), True)
        self.assertEqual(("198.51.100.20",), missing)
        self.assertEqual(
            ["WARNING: LISTEN_IPS not on this host yet: 198.51.100.20; their mappings are not used until the "
             "address is added to this host, then they forward without a reload"],
            [warning.render() for warning in warnings],
        )
        self.assertEqual(
            ["WARNING: LISTEN_IPS not on this host yet: 198.51.100.20; this system cannot check for local "
             "addresses, so traffic from internal clients and this host to mapped ports on them is redirected to "
             "the backends; loha doctor says how to turn the check on"],
            [warning.render() for warning in runtime_binding.missing_listen_ips(state, LocalRoutes(), False)[1]],
        )

    def test_an_unreadable_local_routing_table_is_warned_of_not_taken_for_present_addresses(self):
        state = {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10"}
        for error in (ApplyError("cannot read the local routing table: ip listed no local route"), None):
            with self.subTest(error=error):
                class Unreadable(FakeAdapter):
                    def local_ipv4_networks(self):
                        if error is not None:
                            raise error
                        return ("not-an-address",)

                missing, warnings = runtime_binding.missing_listen_ips(state, Unreadable(), True)
                self.assertIsNone(missing)
                self.assertEqual(["runtime_binding.warning.listen_ips_unreadable"], [w.message_key for w in warnings])

    def test_the_warning_of_a_table_that_cannot_check_is_only_for_the_fixed_mode_without_c9(self):
        fixed = {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10"}
        self.assertEqual(
            ["runtime_binding.warning.listen_local_check_missing"],
            [warning.message_key for warning in listen_local_check_warnings(fixed, False)],
        )
        self.assertEqual((), listen_local_check_warnings(fixed, True))
        self.assertEqual((), listen_local_check_warnings(fixed, None))
        self.assertEqual((), listen_local_check_warnings({**fixed, "LISTEN_IPS": "dynamic"}, False))

    def test_persist_notices_explain_auto_materialization(self):
        resolution = resolve_runtime_binding(
            {
                "EXTERNAL_IFS": "auto",
                "LISTEN_IPS": "auto",
                "DEFAULT_SNAT_IP": "",
            },
            FakeAdapter(),
        )
        notices = runtime_binding_persist_notices(
            {
                "EXTERNAL_IFS": "auto",
                "LISTEN_IPS": "auto",
            },
            resolution,
        )
        self.assertEqual(2, len(notices))
        self.assertIn("EXTERNAL_IFS=auto was resolved to eth0", notices[0].render())
        self.assertIn("LISTEN_IPS=auto was resolved to 203.0.113.10,203.0.113.11", notices[1].render())

    def test_status_description_marks_multi_external_as_out_of_scope(self):
        description = describe_binding_status("external", "eth0,eth1")
        self.assertEqual("out_of_scope_multi", description.status)
        self.assertIn("one external interface", description.message_default)

    def test_status_description_uses_user_facing_invalid_labels(self):
        external = describe_binding_status("external", "bad iface")
        listen = describe_binding_status("listen", "bad ip")
        self.assertEqual("External interface binding is invalid", external.message_default)
        self.assertEqual("Exposure address binding is invalid", listen.message_default)

    def test_summary_lines_include_runtime_binding_statuses(self):
        lines = runtime_binding_summary_lines(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10,203.0.113.11",
            },
            translate=lambda _key, default: default,
        )
        self.assertEqual("External interface binding: compatible now via the configured single-interface binding", lines[0])
        self.assertEqual(
            "Exposure address binding: compatible now via the configured external IP list used for exposure",
            lines[1],
        )

    def test_doctor_results_report_runtime_binding_success(self):
        results = runtime_binding_doctor_results(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
            },
            FakeAdapter(), None,
        )
        self.assertEqual(2, len(results))
        self.assertEqual("pass", results[0].level)
        self.assertIn("external binding uses configured values", results[0].summary)
        self.assertEqual("pass", results[1].level)
        self.assertIn("listener binding uses configured values", results[1].summary)

    def test_doctor_results_explain_auto_resolution(self):
        results = runtime_binding_doctor_results(
            {
                "EXTERNAL_IFS": "auto",
                "LISTEN_IPS": "auto",
                "DEFAULT_SNAT_IP": "",
            },
            FakeAdapter(), None,
        )
        self.assertEqual("pass", results[0].level)
        self.assertIn("EXTERNAL_IFS=auto resolves to external interface eth0", results[0].summary)
        self.assertEqual("materialized EXTERNAL_IFS=eth0", results[0].detail)
        self.assertEqual("pass", results[1].level)
        self.assertIn("LISTEN_IPS=auto resolves on external interface eth0 (203.0.113.10,203.0.113.11)", results[1].summary)
        self.assertEqual("DEFAULT_SNAT_IP=203.0.113.10", results[1].detail)

    def test_doctor_results_explain_auto_multi_route_failure(self):
        results = runtime_binding_doctor_results(
            {
                "EXTERNAL_IFS": "auto",
                "LISTEN_IPS": "auto",
                "DEFAULT_SNAT_IP": "",
            },
            MultiRouteAdapter(), None,
        )
        self.assertEqual(2, len(results))
        self.assertEqual("fail", results[0].level)
        self.assertIn("EXTERNAL_IFS=auto found multiple default IPv4 egress interfaces (eth0,eth2)", results[0].summary)
        self.assertEqual("fail", results[1].level)
        self.assertIn(
            "LISTEN_IPS=auto cannot resolve safely because EXTERNAL_IFS=auto sees multiple default egress interfaces (eth0,eth2)",
            results[1].summary,
        )

    def test_doctor_results_name_interfaces_whatever_the_error_wording(self):
        reworded = ExternalInterfaceError("reworded without any interface name", interfaces=("eth0", "eth2"))
        with mock.patch.object(runtime_binding, "resolve_external_binding", side_effect=reworded):
            results = runtime_binding_doctor_results(
                {"EXTERNAL_IFS": "auto", "LISTEN_IPS": "auto", "DEFAULT_SNAT_IP": ""},
                FakeAdapter(), None,
            )
        self.assertEqual(
            ["doctor.runtime_binding.external_auto_multi", "doctor.runtime_binding.listener_auto_blocked_by_external_auto"],
            [result.summary_key for result in results],
        )
        self.assertEqual(["eth0,eth2", "eth0,eth2"], [result.values["interfaces"] for result in results])

        reworded = ExternalInterfaceError("reworded (with parentheses)", interfaces=())
        with mock.patch.object(runtime_binding, "resolve_external_binding", side_effect=reworded):
            results = runtime_binding_doctor_results(
                {"EXTERNAL_IFS": "auto", "LISTEN_IPS": "auto", "DEFAULT_SNAT_IP": ""},
                FakeAdapter(), None,
            )
        self.assertEqual(["doctor.runtime_binding.external_auto_missing"], [result.summary_key for result in results])

        reworded = ExternalInterfaceError("reworded: without the interface name", interfaces=("eth2",))
        with mock.patch.object(runtime_binding, "resolve_listener_binding", side_effect=reworded):
            results = runtime_binding_doctor_results(
                {"EXTERNAL_IFS": "eth2", "LISTEN_IPS": "auto", "DEFAULT_SNAT_IP": ""},
                FakeAdapter(), None,
            )
        self.assertEqual("doctor.runtime_binding.listener_auto_missing", results[1].summary_key)
        self.assertIn("external interface eth2", results[1].summary)

        unnamed = ExternalInterfaceError("listener error naming no interface", interfaces=())
        with mock.patch.object(runtime_binding, "resolve_listener_binding", side_effect=unnamed):
            results = runtime_binding_doctor_results(
                {"EXTERNAL_IFS": "eth2", "LISTEN_IPS": "auto", "DEFAULT_SNAT_IP": ""},
                FakeAdapter(), None,
            )
        self.assertEqual(("fail", "doctor.runtime_binding.listener_invalid"), (results[1].level, results[1].summary_key))

    def test_doctor_reports_a_binding_ip_cannot_resolve_and_lets_other_errors_through(self):
        state = {"EXTERNAL_IFS": "auto", "LISTEN_IPS": "auto", "DEFAULT_SNAT_IP": ""}
        with mock.patch.object(FakeAdapter, "default_ipv4_ifaces", side_effect=PermissionError("ip: denied")):
            results = runtime_binding_doctor_results(state, FakeAdapter(), None)
        self.assertEqual([("doctor.runtime_binding.external_invalid", "ip: denied")],
                         [(result.summary_key, result.detail) for result in results])
        with mock.patch.object(FakeAdapter, "default_ipv4_ifaces", side_effect=TypeError("a bug")):
            with self.assertRaises(TypeError):
                runtime_binding_doctor_results(state, FakeAdapter(), None)

    def test_doctor_reports_an_invalid_binding_value(self):
        state = {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10", "DEFAULT_SNAT_IP": ""}
        external = runtime_binding_doctor_results({**state, "EXTERNAL_IFS": "eth0/bad"}, FakeAdapter(), None)
        self.assertEqual(["doctor.runtime_binding.external_invalid"], [result.summary_key for result in external])
        self.assertIn("invalid interface name", external[0].detail)
        listener = runtime_binding_doctor_results({**state, "LISTEN_IPS": "203.0.113.999"}, FakeAdapter(), None)
        self.assertEqual(("fail", "doctor.runtime_binding.listener_invalid"), (listener[1].level, listener[1].summary_key))
        self.assertIn("invalid IPv4 value", listener[1].detail)
        self.assertEqual("invalid", describe_binding_status("external", "eth0/bad").status)

    def test_doctor_says_whether_the_loaded_table_checks_for_local_addresses(self):
        state = {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10", "DEFAULT_SNAT_IP": "203.0.113.10"}
        checked = runtime_binding_doctor_results(state, FakeAdapter(), True)
        self.assertEqual(
            [("pass", "doctor.runtime_binding.listen_local_check")],
            [(result.level, result.summary_key) for result in checked[2:]],
        )
        unchecked = runtime_binding_doctor_results(state, FakeAdapter(), False)[2:]
        self.assertEqual(
            [("warn", "doctor.runtime_binding.listen_local_check_missing")],
            [(result.level, result.summary_key) for result in unchecked],
        )
        self.assertIn("is redirected to the backends", unchecked[0].hint)
        self.assertIn(C9_REMEDY, unchecked[0].hint)
        # Without a completed load there is nothing to report on.
        self.assertEqual(2, len(runtime_binding_doctor_results(state, FakeAdapter(), None)))

    def test_every_c9_warning_says_how_to_turn_the_check_on_in_both_languages(self):
        import tomllib
        from pathlib import Path as _Path

        locales = _Path(__file__).resolve().parents[1] / "locales"
        # Full steps where C9 is the subject; a pointer to them where a missing address is.
        steps = {
            "en_US": ("optional", "nft_fib_ipv4", "CONFIG_NFT_FIB_IPV4", "sudo modprobe nft_fib_ipv4",
                      "sudo loha reload", "/etc/modules-load.d/nft_fib_ipv4.conf", "LXC", "on the host"),
            "zh_CN": ("可选", "nft_fib_ipv4", "CONFIG_NFT_FIB_IPV4", "sudo modprobe nft_fib_ipv4",
                      "sudo loha reload", "/etc/modules-load.d/nft_fib_ipv4.conf", "LXC", "宿主机"),
        }
        pointers = {"en_US": "loha doctor says how to turn the check on", "zh_CN": "loha doctor 会说明怎样启用这项检查"}
        doctor_pointers = {"en_US": "the C9 check above says how", "zh_CN": "上面的 C9 检查项说明了怎样启用"}
        for locale in ("en_US", "zh_CN"):
            catalog = tomllib.loads((locales / f"{locale}.toml").read_text(encoding="utf-8"))["messages"]
            full = (
                catalog["runtime_binding"]["warning"]["listen_local_check_missing"],
                catalog["doctor"]["runtime_binding"]["listen_local_check_missing_hint"],
                catalog["install"]["precheck"]["local_check_missing"],
            )
            with self.subTest(locale=locale):
                for text in full:
                    for step in steps[locale]:
                        self.assertIn(step, text)
                self.assertIn(pointers[locale], catalog["runtime_binding"]["warning"]["listen_ips_missing_unchecked"])
                self.assertIn(
                    doctor_pointers[locale], catalog["doctor"]["runtime_binding"]["listen_ips_missing_hint_unchecked"]
                )
        # The English defaults in the code carry the same steps.
        warning = listen_local_check_warnings({"LISTEN_IPS": "203.0.113.10"}, False)[0].render()
        for step in steps["en_US"]:
            self.assertIn(step, warning)

    def test_doctor_warns_for_listen_addresses_not_on_this_host_with_their_outcome(self):
        state = {
            "EXTERNAL_IFS": "eth0",
            "LISTEN_IPS": "198.51.100.99",
            "DEFAULT_SNAT_IP": "198.51.100.99",
        }
        hints = {}
        for local_check in (True, False, None):
            results = runtime_binding_doctor_results(state, FakeAdapter(), local_check)
            missing = results[-1]
            self.assertEqual(("warn", "doctor.runtime_binding.listen_ips_missing"), (missing.level, missing.summary_key))
            self.assertEqual("Runtime binding check: LISTEN_IPS not on this host yet: 198.51.100.99", missing.summary)
            hints[local_check] = missing.hint
        self.assertIn("is not redirected to the backends", hints[True])
        self.assertIn("without a reload", hints[True])
        self.assertIn("is redirected to the backends", hints[False])
        self.assertIn("only if the kernel lacks C9", hints[None])
        unreadable = runtime_binding_doctor_results(state, UnreadableAdapter(), None)[2]
        self.assertEqual(("warn", "doctor.runtime_binding.listen_ips_unreadable"), (unreadable.level, unreadable.summary_key))

    def test_the_dynamic_listen_mode_resolves_nothing_and_warns_of_no_missing_address(self):
        state = {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "Dynamic", "DEFAULT_SNAT_IP": ""}
        updated, notices = sync_runtime_binding_state(state, UnreadableAdapter(), local_check=None)
        self.assertEqual(("dynamic", ""), (updated["LISTEN_IPS"], updated["DEFAULT_SNAT_IP"]))
        self.assertEqual((), notices)
        self.assertEqual(((), ()), runtime_binding.missing_listen_ips(updated, UnreadableAdapter(), None))
        results = runtime_binding_doctor_results(updated, UnreadableAdapter(), None)
        self.assertEqual(["pass", "pass"], [result.level for result in results])
        self.assertEqual("dynamic", describe_binding_status("listen", "dynamic").status)

if __name__ == "__main__":
    unittest.main()


class ListenerAdapter(FakeAdapter):
    """Sockets on loopback, both eth0 addresses, eth1's address and every address, one port each."""

    listeners = {
        ("tcp", 8001, "127.0.0.1"), ("tcp", 8002, "203.0.113.10"), ("tcp", 8003, "198.51.100.20"),
        ("tcp", 8004, "0.0.0.0"), ("tcp", 8005, "203.0.113.11"), ("udp", 8002, "203.0.113.10"),
    }

    def scan_listeners(self):
        return self.listeners


class ListenerConflictTests(unittest.TestCase):
    PORTS = PortSpec(8001, 8005)
    DYNAMIC = {"LISTEN_IPS": "dynamic", "EXTERNAL_IFS": "eth0", "LAN_NETS": "192.168.0.0/16", "HAIRPIN_EXCLUDE_NETS": ""}

    def ports(self, config, listen_ip=None, adapter=None):
        found = listener_conflicts(config, adapter or ListenerAdapter(), [("TCP", listen_ip, self.PORTS)])
        return None if found is None else [port for _proto, port in found]

    def test_a_fixed_mode_rule_conflicts_only_on_the_addresses_it_maps(self):
        fixed = {"LISTEN_IPS": "203.0.113.10,203.0.113.11", "EXTERNAL_IFS": "eth0"}
        self.assertEqual([8002, 8004, 8005], self.ports(fixed))
        self.assertEqual([8004, 8005], self.ports(fixed, listen_ip="203.0.113.11"))
        self.assertEqual([8002, 8004], self.ports({**fixed, "LISTEN_IPS": "203.0.113.10"}))

    def test_a_dynamic_mode_rule_also_maps_the_local_addresses_the_hairpin_entry_takes(self):
        self.assertEqual([8002, 8003, 8004, 8005], self.ports(self.DYNAMIC))
        for key in ("LAN_NETS", "HAIRPIN_EXCLUDE_NETS"):
            with self.subTest(key=key):
                self.assertEqual([8002, 8004, 8005], self.ports({**self.DYNAMIC, key: "198.51.100.0/24"}))
        # The external entry excludes nothing, so its addresses stay mapped inside LAN_NETS.
        self.assertEqual([8002, 8003, 8004, 8005], self.ports({**self.DYNAMIC, "LAN_NETS": "203.0.113.0/24"}))

    def test_without_the_mapped_addresses_a_general_rule_is_compared_by_port(self):
        class NoLocalRoutes(ListenerAdapter):
            def local_ipv4_networks(self):
                raise ApplyError("cannot read the local routing table: ip listed no local route")

        class Unreadable(ListenerAdapter, UnreadableAdapter):
            pass

        every = [8001, 8002, 8003, 8004, 8005]
        self.assertEqual(every, self.ports(self.DYNAMIC, adapter=Unreadable()))
        self.assertEqual(every, self.ports(self.DYNAMIC, adapter=NoLocalRoutes()))
        self.assertEqual(every, self.ports({**self.DYNAMIC, "EXTERNAL_IFS": "eth9"}))
        # Before setup writes loha.conf the recommended configuration lists no listen address yet.
        self.assertEqual(every, self.ports(recommended_config()))

    def test_a_port_two_rules_meet_on_one_socket_is_reported_once(self):
        targets = [("tcp", "203.0.113.10", PortSpec(8004, 8004)), ("tcp", "203.0.113.11", PortSpec(8004, 8004))]
        self.assertEqual((("tcp", 8004),), listener_conflicts({"LISTEN_IPS": "203.0.113.10,203.0.113.11"}, ListenerAdapter(), targets))

    def test_no_listener_scan_gives_none(self):
        class NoScan(ListenerAdapter):
            listeners = None

        self.assertIsNone(self.ports(self.DYNAMIC, adapter=NoScan()))
