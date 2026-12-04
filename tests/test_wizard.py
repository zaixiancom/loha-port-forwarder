import unittest
from contextlib import redirect_stdout
import io
from pathlib import Path
from subprocess import CompletedProcess
import sys

from loha.config import normalize_mapping, recommended_config
from loha.i18n import build_runtime_i18n
from loha.models import CanonicalConfig
from loha.system import SystemAdapter
from loha.wizard import run_config_wizard_flow
from loha.wizard_summary import build_summary
from nft_fixtures import LocalRoutesFromInterfaces, FakeNftProbe


class FakeAdapter(LocalRoutesFromInterfaces, SystemAdapter):
    # Text that makes the capability probe's nft refuse a table, the way a
    # system lacking that capability does.
    refuse = None

    def command_exists(self, name: str) -> bool:
        return True

    def run(self, argv, *, input_text: str = "", check: bool = True, timeout_seconds=None):
        if tuple(argv) == ("nft", "-c", "-f", "-"):
            return CompletedProcess(argv, 0, stdout="", stderr="")
        if not hasattr(self, "probe"):
            self.probe = FakeNftProbe(refuse=self.refuse)
        reply = self.probe.answer(argv, input_text)
        if reply is not None:
            return reply
        raise AssertionError(f"unexpected command in wizard unit tests: {argv!r}")

    def default_ipv4_ifaces(self):
        return ("eth0",)

    def list_interfaces(self):
        return ("lo", "eth0", "eth1", "eth2")

    def global_ipv4s(self, interface: str):
        return {"eth0": ("203.0.113.10",)}.get(interface, ())

    def ipv4_networks(self, interface: str):
        return {"eth1": ("192.168.10.0/24",), "eth2": ("192.168.20.0/24",)}.get(interface, ())

    def nft_apply(self, ruleset: str, *, check_only: bool = False) -> None:
        raise AssertionError("nft_apply should not be used in wizard unit tests")

    def scan_listeners(self):
        return set()


class MultiWanAdapter(FakeAdapter):
    def default_ipv4_ifaces(self):
        return ("eth0", "eth9")

    def list_interfaces(self):
        return ("lo", "eth0", "eth9", "eth1", "eth2")

    def global_ipv4s(self, interface: str):
        return {
            "eth0": ("203.0.113.10",),
            "eth9": ("198.51.100.10", "198.51.100.11"),
        }.get(interface, ())

    def ipv4_networks(self, interface: str):
        return {
            "eth1": ("192.168.10.0/24",),
            "eth2": ("192.168.20.0/24",),
        }.get(interface, ())


class DockerHostAdapter(FakeAdapter):
    """The host also has a Docker bridge and a VPN address, outside LAN_NETS."""

    def list_interfaces(self):
        return ("lo", "eth0", "eth1", "eth2", "docker0", "wg0")

    def global_ipv4s(self, interface: str):
        return {"eth0": ("203.0.113.10",), "eth1": ("192.168.10.1",), "docker0": ("172.17.0.1",),
                "wg0": ("10.9.0.5",)}.get(interface, ())

    def ipv4_networks(self, interface: str):
        return {"eth1": ("192.168.10.0/24",), "eth2": ("192.168.20.0/24",), "docker0": ("172.17.0.0/16",),
                "wg0": ("10.9.0.0/24",)}.get(interface, ())


class NoFibAdapter(FakeAdapter):
    refuse = "fib daddr"


# The questions one pass through the installer's wizard asks in the dynamic
# listen mode on FakeAdapter: external interface, listen mode, internal
# interfaces, internal networks, then the exposure and egress sections.
DYNAMIC_PASS = 9


def _answers(*given, extra=20):
    """An input function giving these answers, then Enter for a default at most ``extra`` times.

    The limit turns a wizard that keeps asking, say after a broken return to
    the network section, into a failure instead of a hang.
    """
    answers = iter((*given, *[""] * extra))

    def answer(prompt):
        try:
            return next(answers)
        except StopIteration:
            raise AssertionError(f"the wizard asked more than expected: {prompt!r}") from None

    return answer


class WizardListenModeTests(unittest.TestCase):
    def _flow(self, adapter, *answers, initial=None, **kwargs):
        output = io.StringIO()
        with redirect_stdout(output):
            outcome = run_config_wizard_flow(
                adapter, initial=initial or recommended_config(), input_func=_answers(*answers), show_summary=False, **kwargs, local_check=None
            )
        return outcome.config, output.getvalue()

    def test_choosing_the_dynamic_mode_saves_it_without_a_source_address(self):
        adapter = FakeAdapter()
        fixed = normalize_mapping({
            "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10", "DEFAULT_SNAT_IP": "203.0.113.10",
            "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
        })
        config, shown = self._flow(adapter, "", "2", initial=fixed)
        self.assertEqual(("dynamic", ""), (config["LISTEN_IPS"], config["DEFAULT_SNAT_IP"]))
        self.assertIn(" 2. Dynamic: follow the addresses on eth0", shown)
        self.assertNotIn("External IPv4 Addresses Used for Exposure", shown)
        self.assertNotIn("Primary External IP", shown)
        # No other address of this host is outside LAN_NETS, so nothing is offered.
        self.assertNotIn("HAIRPIN_EXCLUDE_NETS", shown)
        # The choice was probed in the dynamic mode, with the fib match it needs.
        self.assertTrue(any("fib daddr" in table for table in adapter.probe.loaded))
        summary = dict(build_summary(config))["Network Topology"]
        self.assertIn("External IPv4 addresses used for exposure: dynamic (follows the addresses on eth0)", summary)
        self.assertIn("Networks excluded from hairpin: (none)", summary)
        self.assertFalse(any(line.startswith("Primary external IP") for line in summary))

    def test_the_fixed_mode_is_the_default_and_is_not_probed(self):
        adapter = FakeAdapter()
        config, _shown = self._flow(adapter)
        self.assertEqual(("203.0.113.10", "203.0.113.10"), (config["LISTEN_IPS"], config["DEFAULT_SNAT_IP"]))
        self.assertFalse(hasattr(adapter, "probe"))

    def test_a_dynamic_config_keeps_the_dynamic_mode_by_default(self):
        initial = normalize_mapping({
            "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "dynamic", "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
        })
        config, _shown = self._flow(FakeAdapter(), initial=initial)
        self.assertEqual("dynamic", config["LISTEN_IPS"])
        # Back to fixed: "dynamic" is not offered as an address.
        config, shown = self._flow(FakeAdapter(), "", "1", initial=initial)
        self.assertEqual(("203.0.113.10", "203.0.113.10"), (config["LISTEN_IPS"], config["DEFAULT_SNAT_IP"]))
        self.assertNotIn("dynamic (current)", shown)

    def test_other_host_networks_are_written_to_hairpin_exclude_nets_only_when_confirmed(self):
        config, shown = self._flow(DockerHostAdapter(), "", "2", "", "", "1")
        self.assertIn("forwarded to the backend, unless their networks are in HAIRPIN_EXCLUDE_NETS: "
                      "docker0 172.17.0.1, wg0 10.9.0.5", shown)
        self.assertEqual("172.17.0.0/16,10.9.0.0/24", config["HAIRPIN_EXCLUDE_NETS"])
        config, _shown = self._flow(DockerHostAdapter(), "", "2", "", "", "2")
        self.assertEqual("", config["HAIRPIN_EXCLUDE_NETS"])
        # Networks already listed are kept, and only the others are offered.
        initial = normalize_mapping({
            "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "dynamic", "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
            "HAIRPIN_EXCLUDE_NETS": "10.9.0.0/24",
        })
        config, shown = self._flow(DockerHostAdapter(), "", "", "", "", "1", initial=initial)
        self.assertIn(" 1. Add 172.17.0.0/16 to HAIRPIN_EXCLUDE_NETS (recommended)", shown)
        self.assertEqual("10.9.0.0/24,172.17.0.0/16", config["HAIRPIN_EXCLUDE_NETS"])
        # The fixed mode does not use the key, so it does not ask.
        _config, shown = self._flow(DockerHostAdapter(), "", "1")
        self.assertNotIn("HAIRPIN_EXCLUDE_NETS", shown)

    def test_hairpin_exclude_nets_never_hold_a_network_inside_another(self):
        # A listed network inside a suggested one gives way to it.
        initial = normalize_mapping({
            "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "dynamic", "LAN_IFS": "eth1", "LAN_NETS": "192.168.10.0/24",
            "HAIRPIN_EXCLUDE_NETS": "172.17.0.1/32",
        })

        class TwoDockerAddresses(DockerHostAdapter):
            def global_ipv4s(self, interface: str):
                return ("172.17.0.1", "172.17.0.9") if interface == "docker0" else super().global_ipv4s(interface)

        config, shown = self._flow(TwoDockerAddresses(), "", "", "", "", "1", initial=initial)
        self.assertIn(" 1. Add 172.17.0.0/16,10.9.0.0/24 to HAIRPIN_EXCLUDE_NETS (recommended)", shown)
        self.assertEqual("172.17.0.0/16,10.9.0.0/24", config["HAIRPIN_EXCLUDE_NETS"])

        # A suggested network inside another suggested one is not offered.
        class NestedBridges(DockerHostAdapter):
            def list_interfaces(self):
                return ("lo", "eth0", "eth1", "br0", "br1")

            def global_ipv4s(self, interface: str):
                return {"br0": ("10.0.0.1",), "br1": ("10.0.5.1",)}.get(interface) or super().global_ipv4s(interface)

            def ipv4_networks(self, interface: str):
                return {"br0": ("10.0.0.0/16",), "br1": ("10.0.5.0/24",)}.get(interface) or super().ipv4_networks(
                    interface
                )

        config, shown = self._flow(NestedBridges(), "", "2", "", "", "1")
        self.assertIn(" 1. Add 10.0.0.0/16 to HAIRPIN_EXCLUDE_NETS (recommended)", shown)
        self.assertEqual("10.0.0.0/16", normalize_mapping(config.as_dict())["HAIRPIN_EXCLUDE_NETS"])

    def test_detected_lan_nets_keep_only_the_outer_of_nested_networks(self):
        # Addresses in 10.0.0.0/16 and in 10.0.5.0/24 inside it on the internal interface: offering
        # both as the default would have the configuration refuse the overlap.
        class NestedLanAdapter(FakeAdapter):
            def ipv4_networks(self, interface: str):
                return ("10.0.5.0/24", "10.0.0.0/16") if interface == "eth1" else super().ipv4_networks(interface)

        config, _shown = self._flow(NestedLanAdapter())
        self.assertEqual("10.0.0.0/16", normalize_mapping(config.as_dict())["LAN_NETS"])

    def test_a_suggested_network_that_holds_an_external_address_shrinks_to_the_address(self):
        class SharedSubnetAdapter(FakeAdapter):
            # A management address in the external interface's own subnet.
            def list_interfaces(self):
                return ("lo", "eth0", "eth1", "mgmt0")

            def global_ipv4s(self, interface):
                return {"eth0": ("203.0.113.10",), "mgmt0": ("203.0.113.5",)}.get(interface, ())

            def ipv4_networks(self, interface):
                return {"eth0": ("203.0.113.0/24",), "eth1": ("192.168.10.0/24",),
                        "mgmt0": ("203.0.113.0/24",)}.get(interface, ())

        config, shown = self._flow(SharedSubnetAdapter(), "", "2", "", "", "1")
        # Excluding 203.0.113.0/24 would turn hairpin off on the external address.
        self.assertIn(" 1. Add 203.0.113.5/32 to HAIRPIN_EXCLUDE_NETS (recommended)", shown)
        self.assertEqual("203.0.113.5/32", config["HAIRPIN_EXCLUDE_NETS"])

    def test_a_system_without_the_fib_match_is_sent_back_to_choose_again(self):
        answers = ("", "2", *[""] * (DYNAMIC_PASS - 2), "", "1")
        config, shown = self._flow(NoFibAdapter(), *answers)
        self.assertIn("Capabilities: missing C9 (kernel ", shown)
        self.assertEqual("203.0.113.10", config["LISTEN_IPS"])

    def test_a_dry_run_does_not_probe(self):
        adapter = NoFibAdapter()
        config, _shown = self._flow(adapter, "", "2", probe_dynamic=False)
        self.assertEqual("dynamic", config["LISTEN_IPS"])
        self.assertFalse(hasattr(adapter, "probe"))

    def test_the_saved_external_interface_and_its_addresses_are_the_defaults(self):
        saved = normalize_mapping({"EXTERNAL_IFS": "eth9", "LISTEN_IPS": "198.51.100.11", "LAN_IFS": "eth1",
                                   "LAN_NETS": "192.168.10.0/24"})
        config, shown = self._flow(MultiWanAdapter(), initial=saved)
        self.assertEqual("eth9", config["EXTERNAL_IFS"])
        self.assertEqual("198.51.100.11", config["LISTEN_IPS"])
        self.assertIn("198.51.100.10", shown)

    def test_without_detected_interfaces_the_saved_external_interface_is_the_default(self):
        class NoInterfacesAdapter(FakeAdapter):
            def default_ipv4_ifaces(self):
                return ()

            def list_interfaces(self):
                return ("lo",)

        saved = normalize_mapping({"EXTERNAL_IFS": "eth9", "LISTEN_IPS": "198.51.100.11", "LAN_IFS": "eth1",
                                   "LAN_NETS": "192.168.10.0/24"})
        config, _shown = self._flow(NoInterfacesAdapter(), initial=saved)
        self.assertEqual("eth9", config["EXTERNAL_IFS"])

    def test_leaving_the_dynamic_mode_offers_no_address_of_another_interface(self):
        class AddresslessWanAdapter(MultiWanAdapter):
            def global_ipv4s(self, interface: str):
                return {"eth0": ("203.0.113.10",)}.get(interface, ())

        saved = normalize_mapping({"EXTERNAL_IFS": "eth9", "LISTEN_IPS": "dynamic", "LAN_IFS": "eth1",
                                   "LAN_NETS": "192.168.10.0/24"})
        # Enter at the address prompt has no default to accept, so it is asked again.
        config, _shown = self._flow(AddresslessWanAdapter(), "", "1", "", "198.51.100.30", initial=saved)
        self.assertEqual("198.51.100.30", config["LISTEN_IPS"])


class WizardSummaryTests(unittest.TestCase):
    def test_summary_uses_four_fixed_sections(self):
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )
        titles = [title for title, _lines in build_summary(config)]
        self.assertEqual(
            ["Network Topology", "Exposure and Protection", "Default Egress NAT", "Advanced Settings"],
            titles,
        )

    def test_summary_shows_effective_protection_and_warnings(self):
        config = normalize_mapping(
            {"EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10", "LAN_IFS": "br0", "LAN_NETS": "172.0.0.0/8"}
        )
        exposure = dict(build_summary(config))["Exposure and Protection"]
        self.assertEqual(
            [
                "Protection scope: exposed backends and protected networks",
                "Protected networks (private parts of the internal networks): 172.16.0.0/12",
                "Hairpin NAT: on",
                "Warning: LAN_NETS entries mixing private and public addresses (check LAN_NETS): 172.0.0.0/8",
                "Warning: LAN_NETS entries reachable directly from the WAN: 172.0.0.0/8",
            ],
            exposure,
        )

    def test_summary_of_unconfigured_defaults_shows_the_default_scope(self):
        exposure = dict(build_summary(recommended_config()))["Exposure and Protection"]
        self.assertEqual(["Protection scope: exposed backends and protected networks", "Hairpin NAT: on"], exposure)

    def test_wizard_retries_nets_with_nothing_to_protect_in_place(self):
        answers = iter(["", "", "", "", "198.51.100.0/24", "2", "", "198.51.100.0/25", "", "", "", "", "", ""])
        output = io.StringIO()
        with redirect_stdout(output):
            config = run_config_wizard_flow(
                FakeAdapter(), initial=recommended_config(), input_func=lambda _prompt: next(answers), local_check=None
            ).config
        self.assertIn("PROTECTION_MODE=nets needs PROTECTED_NETS", output.getvalue())
        self.assertEqual(("nets", "198.51.100.0/25"), (config["PROTECTION_MODE"], config["PROTECTED_NETS"]))

    def test_wizard_offers_strict_mode_without_asking_for_protected_networks(self):
        prompts = []
        answers = iter(["", "", "", "", "", "4", "", "", "", "", "", "", ""])

        def answer(prompt):
            prompts.append(prompt)
            return next(answers)

        output = io.StringIO()
        with redirect_stdout(output):
            config = run_config_wizard_flow(FakeAdapter(), initial=recommended_config(), input_func=answer, local_check=None).config
        self.assertEqual(("all", ""), (config["PROTECTION_MODE"], config["PROTECTED_NETS"]))
        self.assertIn("4. All destinations (strict mode; drops other programs' forwarding)", output.getvalue())
        self.assertNotIn("Protected Networks", output.getvalue())
        exposure = dict(build_summary(config))["Exposure and Protection"]
        self.assertEqual(
            "Protection scope: strict mode; every new connection from the external interface "
            "that LOHA did not authorize is dropped",
            exposure[0],
        )

    def test_summary_includes_runtime_binding_status_lines(self):
        config = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10,203.0.113.11",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "br0",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )
        network_lines = build_summary(config)[0][1]
        self.assertIn("External interface binding: compatible now via the configured single-interface binding", network_lines)
        self.assertIn(
            "Exposure address binding: compatible now via the configured external IP list used for exposure",
            network_lines,
        )

    def test_wizard_accepts_detected_defaults_with_enter(self):
        answers = iter(["", "", "", "", "", "", "", "", "", "", ""])
        config = run_config_wizard_flow(
            FakeAdapter(),
            initial=recommended_config(),
            input_func=lambda _prompt: next(answers),
            local_check=None,
        ).config
        self.assertEqual("eth0", config["EXTERNAL_IFS"])
        self.assertEqual("203.0.113.10", config["LISTEN_IPS"])
        self.assertEqual("eth1", config["LAN_IFS"])
        self.assertEqual("192.168.10.0/24", config["LAN_NETS"])
        self.assertEqual("off", config["ENABLE_EGRESS_SNAT"])
        self.assertEqual("off", config["ENABLE_TCPMSS_CLAMP"])
        self.assertEqual(("both", ""), (config["PROTECTION_MODE"], config["PROTECTED_NETS"]))

    def test_wizard_cancel_token_aborts_from_network_section(self):
        answers = iter(["0"])
        with self.assertRaises(KeyboardInterrupt):
            run_config_wizard_flow(
                FakeAdapter(),
                initial=recommended_config(),
                input_func=lambda _prompt: next(answers),
                show_summary=False,
                local_check=None,
            )

    def test_wizard_refuses_an_unknown_stage_before_asking_anything(self):
        def answer(prompt):
            raise AssertionError(f"the wizard asked a question: {prompt!r}")

        with self.assertRaisesRegex(ValueError, "unsupported wizard stage: nowhere"):
            run_config_wizard_flow(FakeAdapter(), initial=recommended_config(), input_func=answer, initial_stage="nowhere", local_check=None)

    def test_wizard_flow_can_resume_from_advanced_without_internal_summary(self):
        initial = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "ENABLE_HAIRPIN": "on",
                "ENABLE_EGRESS_SNAT": "off",
            }
        )
        answers = iter(["", "", "", "", "", "", ""])
        outcome = run_config_wizard_flow(
            FakeAdapter(),
            initial=initial,
            initial_stage="advanced",
            show_summary=False,
            input_func=lambda _prompt: next(answers),
            local_check=None,
        )
        self.assertEqual("system", outcome.config["RP_FILTER_MODE"])
        self.assertTrue(outcome.advanced_checked)

    def test_wizard_saves_a_listen_address_not_up_yet_with_the_outcome_of_the_recorded_load(self):
        initial = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.99",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
            }
        )
        prefix = "WARNING: LISTEN_IPS not on this host yet: 203.0.113.99; "
        for local_check, outcome in (
            (True, "their mappings are not used until the address is added to this host"),
            (False, "mapped ports on them is redirected to the backends"),
            (None, "only where the kernel lacks C9, the nftables fib match; loha doctor says which applies"),
        ):
            with self.subTest(local_check=local_check):
                answers = iter(["", "", "", "", "", "", ""])
                outcome_ = run_config_wizard_flow(
                    FakeAdapter(),
                    initial=initial,
                    initial_stage="advanced",
                    show_summary=False,
                    input_func=lambda _prompt: next(answers),
                    local_check=local_check,
                )
                self.assertEqual("203.0.113.99", outcome_.config["LISTEN_IPS"])
                (notice,) = [notice.render() for notice in outcome_.persist_notices]
                self.assertTrue(notice.startswith(prefix), notice)
                self.assertIn(outcome, notice)

    def test_wizard_materializes_imported_auto_bindings_before_accepting_defaults(self):
        raw = recommended_config().as_dict()
        raw.update(
            {
                "EXTERNAL_IFS": "auto",
                "LISTEN_IPS": "auto",
                "DEFAULT_SNAT_IP": "",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
            }
        )
        answers = iter(["", "", "", "", "", "", "", "", "", ""])
        config = run_config_wizard_flow(
            FakeAdapter(),
            initial=CanonicalConfig(raw),
            input_func=lambda _prompt: next(answers),
            local_check=None,
        ).config
        self.assertEqual("eth0", config["EXTERNAL_IFS"])
        self.assertEqual("203.0.113.10", config["DEFAULT_SNAT_IP"])
        self.assertNotEqual("auto", config["LISTEN_IPS"])

    def test_wizard_recomputes_listen_candidates_after_external_selection(self):
        answers = iter(["2", "", "", "", "", "", "", "", "", "", "", ""])
        config = run_config_wizard_flow(
            MultiWanAdapter(),
            initial=recommended_config(),
            input_func=lambda _prompt: next(answers),
            local_check=None,
        ).config
        self.assertEqual("eth9", config["EXTERNAL_IFS"])
        self.assertEqual("198.51.100.10,198.51.100.11", config["LISTEN_IPS"])
        self.assertEqual("198.51.100.10", config["DEFAULT_SNAT_IP"])

    def test_wizard_allows_direct_listen_ip_input_when_candidates_exist(self):
        answers = iter(["", "", "198.51.100.20,198.51.100.21", "", "", "", "", "", "", "", "", ""])
        config = run_config_wizard_flow(
            MultiWanAdapter(),
            initial=recommended_config(),
            input_func=lambda _prompt: next(answers),
            local_check=None,
        ).config
        self.assertEqual("198.51.100.20,198.51.100.21", config["LISTEN_IPS"])
        self.assertEqual("198.51.100.20", config["DEFAULT_SNAT_IP"])

    def test_wizard_allows_direct_lan_net_input_when_candidates_exist(self):
        answers = iter(["", "", "", "", "10.10.0.0/24,10.20.0.0/24", "", "", "", "", "", ""])
        config = run_config_wizard_flow(
            FakeAdapter(),
            initial=recommended_config(),
            input_func=lambda _prompt: next(answers),
            local_check=None,
        ).config
        self.assertEqual("10.10.0.0/24,10.20.0.0/24", config["LAN_NETS"])

    def test_wizard_retries_invalid_direct_lan_nets_in_place(self):
        answers = iter(["", "", "", "", "not-a-cidr", "10.10.0.0/24", "", "", "", "", "", ""])
        config = run_config_wizard_flow(
            FakeAdapter(),
            initial=recommended_config(),
            input_func=lambda _prompt: next(answers),
            local_check=None,
        ).config
        self.assertEqual("10.10.0.0/24", config["LAN_NETS"])

    def test_wizard_displays_imported_lan_nets_as_current_candidates(self):
        initial = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24,10.20.0.0/24",
                "PROTECTION_MODE": "backends",
            }
        )
        answers = iter(["", "", "", "", "", "", "", "", "", ""])
        output = io.StringIO()
        with redirect_stdout(output):
            config = run_config_wizard_flow(
                FakeAdapter(),
                initial=initial,
                input_func=lambda _prompt: next(answers),
                local_check=None,
            ).config
        rendered = output.getvalue()
        self.assertIn(" 1. 192.168.10.0/24 (current)", rendered)
        self.assertIn(" 2. 10.20.0.0/24 (current)", rendered)
        self.assertEqual("192.168.10.0/24,10.20.0.0/24", config["LAN_NETS"])

    def test_wizard_retries_duplicate_multi_selection_in_place(self):
        answers = iter(["", "", "", "1,1", "1", "", "", "", "", "", "", ""])
        config = run_config_wizard_flow(
            FakeAdapter(),
            initial=recommended_config(),
            input_func=lambda _prompt: next(answers),
            local_check=None,
        ).config
        self.assertEqual("eth1", config["LAN_IFS"])

    def test_wizard_retries_a_multi_selection_with_non_ascii_digits_in_place(self):
        for answer in ("\u00b2", "1,\u00b2", "\u0661"):
            with self.subTest(answer=answer):
                answers = iter(["", "", "", answer, "1", "", "", "", "", "", "", ""])
                output = io.StringIO()
                with redirect_stdout(output):
                    config = run_config_wizard_flow(
                        FakeAdapter(),
                        initial=recommended_config(),
                        input_func=lambda _prompt: next(answers),
                        local_check=None,
                    ).config
                self.assertEqual("eth1", config["LAN_IFS"])

    def test_cli_wizard_flow_can_skip_gateway_section_and_keep_existing_gateway_values(self):
        initial = normalize_mapping(
            {
                "EXTERNAL_IFS": "eth0",
                "LISTEN_IPS": "203.0.113.10",
                "DEFAULT_SNAT_IP": "203.0.113.10",
                "LAN_IFS": "eth1",
                "LAN_NETS": "192.168.10.0/24",
                "PROTECTION_MODE": "backends",
                "ENABLE_EGRESS_SNAT": "off",
                "RP_FILTER_MODE": "system",
                "CONNTRACK_MODE": "system",
            }
        )
        answers = iter(["", "", "", "", "", "", "", "", "", "", ""])
        outcome = run_config_wizard_flow(
            FakeAdapter(),
            initial=initial,
            show_summary=False,
            surface="cli",
            input_func=lambda _prompt: next(answers),
            local_check=None,
        )
        self.assertEqual("off", outcome.config["ENABLE_EGRESS_SNAT"])
        self.assertEqual("system", outcome.config["RP_FILTER_MODE"])
        self.assertFalse(outcome.advanced_checked)


class AllOptionsAdapter(MultiWanAdapter):
    """Adds an internal interface without networks, so LAN_NETS falls back to the detected default."""

    def list_interfaces(self):
        return (*super().list_interfaces(), "eth3")


TRANSCRIPT_DIR = Path(__file__).resolve().parent / "fixtures" / "wizard"
LOCALE_DIR = Path(__file__).resolve().parents[1] / "locales"

_EVERY_OPTION = (
    "2", "7", "1", "198.51.100.11,198.51.100.10", "2", "4", "not-a-cidr", "10.30.0.0/24", "2", "10.30.0.0/25", "2",
    "1", "10.30.0.128/25", "2", "1", "1", "3", "1", "1", "10.30.0.0/24", "2", "5", "200000", "1",
)
_BACK_NAVIGATION_START = {
    "EXTERNAL_IFS": "eth0", "LISTEN_IPS": "203.0.113.10", "DEFAULT_SNAT_IP": "203.0.113.10",
    "LAN_IFS": "eth1,eth2", "LAN_NETS": "192.168.10.0/24,192.168.20.0/24",
    "ENABLE_EGRESS_SNAT": "on", "EGRESS_NETS": "192.168.10.0/24",
    "ENABLE_STRICT_LAN_VALIDATION": "on", "INTERNAL_IFS": "eth2", "TRUSTED_INTERNAL_NETS": "192.168.20.0/24",
}

# name: (adapter, starting config or None for the recommended one, surface, locale or None for the
# texts in the code, answers). Each golden file holds what a terminal shows, prompts and answers
# included, then the outcome; any change to the questions, their order, defaults or texts fails.
TRANSCRIPT_CASES = {
    "installer_recommended": (FakeAdapter, None, "installer", None, ("",) * 11),
    "installer_every_option": (AllOptionsAdapter, None, "installer", None, _EVERY_OPTION),
    "cli_dynamic_gateway": (
        DockerHostAdapter, None, "cli", None,
        ("", "2", "", "", "1", "", "", "", "", "", "", "1", "1", "", "", "", "", "1"),
    ),
    # Egress off and recommended advanced settings, then back to egress: the defaults offered the
    # second time show what the first pass cleared.
    "installer_back_navigation": (
        FakeAdapter, _BACK_NAVIGATION_START, "installer", None,
        ("", "", "", "", "", "", "", "", "2", "", "4", "1", "", "2", "", "", "", "1", "", "", "", "", "1"),
    ),
    "installer_summary_cancel": (FakeAdapter, None, "installer", None, ("",) * 10 + ("0",)),
    "locale_en_US": (AllOptionsAdapter, None, "installer", "en_US", _EVERY_OPTION),
    "locale_zh_CN": (AllOptionsAdapter, None, "installer", "zh_CN", _EVERY_OPTION),
}


def run_transcript(name: str) -> str:
    """The terminal transcript of one case: output, each prompt with its answer, then the outcome."""
    adapter_class, start, surface, locale, given = TRANSCRIPT_CASES[name]
    answers = list(given)
    i18n = build_runtime_i18n(LOCALE_DIR, requested_locale=locale) if locale else None

    def answer(prompt):
        if not answers:
            raise AssertionError(f"the wizard asked more than expected: {prompt!r}")
        sys.stdout.write(f"{prompt}{answers[0]}\n")
        return answers.pop(0)

    output = io.StringIO()
    with redirect_stdout(output):
        try:
            outcome = run_config_wizard_flow(
                adapter_class(), initial=normalize_mapping(start) if start else recommended_config(),
                input_func=answer, i18n=i18n, surface=surface,
                local_check=None,
            )
        except KeyboardInterrupt as exc:
            print(f"--- raised KeyboardInterrupt: {exc} ---")
        else:
            print("--- outcome ---")
            for key, value in sorted(outcome.config.as_dict().items()):
                print(f"{key}={value}")
            print(f"advanced_checked={outcome.advanced_checked}")
            for notice in outcome.persist_notices:
                print(f"notice: {notice.render()}")
    if answers:
        raise AssertionError(f"the wizard finished with answers left: {answers!r}")
    return output.getvalue()


class WizardTranscriptTests(unittest.TestCase):
    maxDiff = None

    def test_transcripts_match_the_golden_files(self):
        for name in TRANSCRIPT_CASES:
            with self.subTest(case=name):
                golden = (TRANSCRIPT_DIR / f"{name}.txt").read_text(encoding="utf-8")
                self.assertEqual(golden, run_transcript(name))

    def test_end_of_input_at_any_question_stops_the_wizard(self):
        # EOF is no answer: taking it for Enter would save defaults nobody chose.
        questions = len(TRANSCRIPT_CASES["installer_recommended"][4])
        for stop_at in range(1, questions + 1):
            reads = []

            def answer(_prompt):
                reads.append(None)
                if len(reads) == stop_at:
                    raise EOFError
                return ""

            with self.subTest(read=stop_at), redirect_stdout(io.StringIO()):
                with self.assertRaises(EOFError):
                    run_config_wizard_flow(FakeAdapter(), initial=recommended_config(), input_func=answer, local_check=None)
                self.assertEqual(stop_at, len(reads))


if __name__ == "__main__":
    unittest.main()
