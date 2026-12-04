import unittest
from unittest.mock import patch

from loha.cli_protocol import _exit_code_for_exception, _json_error_payload, _localized_exception_message
from loha.i18n import build_runtime_i18n, resolve_locale_directory
from loha.models import BackendRecord, PortRecord, PortSpec, RenderContext, RulesFile
from loha.render import render_ruleset
from loha.rules import (
    add_backend,
    add_port_rule,
    check_listen_addresses,
    exposure_summary_lines,
    mapping_count,
    normalize_destination,
    parse_port_spec,
    parse_rules_text,
    prune_port_rules,
    remove_backend,
    remove_port_rule,
    render_rules_text,
)
from loha.exceptions import RULES_ERROR_TEXT, RulesError, RulesSyntaxError, RulesValidationError
from test_render import base_config


class RulesTests(unittest.TestCase):
    def test_plus_offset_normalizes_to_range(self):
        spec = parse_port_spec("5001+99", allow_plus=True)
        self.assertEqual("5001-5100", spec.canonical)

    def test_ports_are_written_in_ascii_digits_only(self):
        # str.isdigit() also accepts superscripts, which int() then rejects,
        # and other scripts' digits, which int() quietly reads as numbers.
        cases = {
            "\u00b2": "invalid_port_syntax",
            "\u0668\u0660": "invalid_port_syntax",
            "8\u00b2": "invalid_port_syntax",
            "\u00b2-90": "invalid_port_range",
            "80-\u0669\u0660": "invalid_port_range",
            "\u00b2+9": "invalid_port_offset",
            "80+\u00b2": "invalid_port_offset",
        }
        for text, code in cases.items():
            with self.subTest(text=text), self.assertRaises(RulesValidationError) as raised:
                parse_port_spec(text, allow_plus=True)
            self.assertEqual(code, raised.exception.code)
        with self.assertRaises(RulesValidationError):
            parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t\u00b2\tWEB\t80\n")

    def test_prune_requires_full_range_containment(self):
        rules = parse_rules_text(
            "BACKEND\tVM_WEB\t192.168.10.20\n"
            "PORT\ttcp\t5090-5120\tVM_WEB\t5090-5120\n"
            "PORT\ttcp\t6001-6100\tVM_WEB\t6051-6150\n"
        )
        pruned = prune_port_rules(rules, proto="tcp", range_spec="6001-6100")
        self.assertEqual(1, len(pruned.ports))
        self.assertEqual("5090-5120", pruned.ports[0].listen.canonical)

    def test_add_and_remove_port_round_trip(self):
        rules = add_backend(parse_rules_text(""), "VM_WEB", "192.168.10.20")
        rules = add_port_rule(rules, "tcp", "8080", "VM_WEB", "80")
        self.assertEqual(1, len(rules.ports))
        rules = remove_port_rule(rules, "tcp", "8080")
        self.assertEqual(0, len(rules.ports))

    def test_backend_names_need_no_role_prefix_and_ignore_case(self):
        text = "BACKEND\tweb\t192.168.10.20\nPORT\ttcp\t8080\tWeb\t80\n"
        rules = parse_rules_text(text)
        self.assertEqual("WEB", rules.backends[0].name)
        self.assertEqual("WEB", rules.ports[0].destination)
        rendered = render_rules_text(rules)
        self.assertEqual("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t8080\tWEB\t80\n", rendered)
        self.assertEqual(rules, parse_rules_text(rendered))
        self.assertEqual(rules, remove_backend(add_backend(rules, "db", "192.168.10.30"), "DB"))

    def test_backend_names_start_with_a_letter(self):
        for name in ("_web", "1web", "web-1"):
            with self.subTest(name=name), self.assertRaisesRegex(RulesValidationError, "must start with a letter"):
                parse_rules_text(f"BACKEND\t{name}\t192.168.10.20\n")

    def test_alias_is_an_unknown_rule_type(self):
        with self.assertRaisesRegex(RulesSyntaxError, r"^line 1: unknown rule type \(ALIAS\)$"):
            parse_rules_text("ALIAS\tVM_WEB\t192.168.10.20\n")

    def test_a_destination_shaped_like_ipv4_is_read_as_an_address(self):
        with self.assertRaisesRegex(RulesValidationError, r"backend \(WEB\) does not exist"):
            parse_rules_text("PORT\ttcp\t8080\tweb\t80\n")

    def test_loopback_addresses_are_refused_as_backends_everywhere(self):
        rules = parse_rules_text("BACKEND\tWEB\t192.168.10.20\n")
        for address in ("127.0.0.1", "127.255.255.254"):
            refused = f"loopback addresses cannot be backends: {address}$"
            for name, attempt in (
                ("BACKEND line", lambda: parse_rules_text(f"BACKEND\tWEB\t{address}\n")),
                ("PORT line", lambda: parse_rules_text(f"PORT\ttcp\t8080\t{address}\t80\n")),
                ("backend add", lambda: add_backend(rules, "LOCAL", address)),
                ("port add", lambda: add_port_rule(rules, "tcp", "8080", address, "80")),
            ):
                with self.subTest(address=address, via=name), self.assertRaisesRegex(RulesValidationError, refused):
                    attempt()
        # The neighbours of 127.0.0.0/8 are ordinary addresses.
        self.assertEqual("128.0.0.1", add_backend(rules, "NEXT", "128.0.0.1").backend_map()["NEXT"])
        self.assertEqual("126.255.255.255", parse_rules_text("PORT\ttcp\t8080\t126.255.255.255\t80\n").ports[0].destination)

    def test_a_destination_is_normalized_the_same_way_everywhere(self):
        rules = parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t8080\tWEB\t80\n")
        self.assertEqual("WEB", normalize_destination("web"))
        self.assertEqual("192.168.10.30", normalize_destination("192.168.10.30"))
        self.assertEqual((), prune_port_rules(rules, destination="web").ports)

    def test_bracketed_listen_addresses_are_refused_as_ipv6(self):
        for listen in ("[2001:db8::1]:8443", "[2001:db8::1]:20000-21000"):
            with self.subTest(listen=listen), self.assertRaisesRegex(
                RulesValidationError, "IPv6 listen addresses are not supported yet"
            ):
                parse_rules_text(f"BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t{listen}\tWEB\t443\n")
        # The backend port column is no listen address, so it gets the plain port error.
        with self.assertRaisesRegex(RulesValidationError, r"invalid port syntax: \[2001:db8::1\]:443"):
            parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t443\tWEB\t[2001:db8::1]:443\n")

    def test_a_listen_address_limits_a_rule_to_that_address(self):
        text = (
            "BACKEND\tWEB\t192.168.10.20\n"
            "PORT\ttcp\t443\tWEB\t443\n"
            "PORT\ttcp\t203.0.113.11:8443\tWEB\t443\n"
            "PORT\tudp\t203.0.113.11:20000-20002\tWEB\t20000-20002\n"
        )
        rules = parse_rules_text(text)
        self.assertEqual([None, "203.0.113.11", "203.0.113.11"], [record.listen_ip for record in rules.ports])
        self.assertEqual("20000-20002", rules.ports[2].listen.canonical)
        self.assertEqual(text, render_rules_text(rules))
        with self.assertRaisesRegex(RulesValidationError, "invalid IPv4 value: admin"):
            parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\tadmin:8443\tWEB\t443\n")

    def test_the_same_port_on_two_listen_addresses_may_go_to_different_backends(self):
        rules = parse_rules_text(
            "BACKEND\tWEB\t192.168.10.20\nBACKEND\tAPI\t192.168.10.30\n"
            "PORT\ttcp\t203.0.113.10:443\tWEB\t443\n"
            "PORT\ttcp\t203.0.113.11:443\tAPI\t443\n"
        )
        self.assertEqual(2, len(rules.ports))
        with self.assertRaisesRegex(RulesValidationError, r"^line 3: .*\(203\.0\.113\.10:440-450\) overlaps with line 2"):
            parse_rules_text(
                "BACKEND\tWEB\t192.168.10.20\n"
                "PORT\ttcp\t203.0.113.10:443\tWEB\t443\n"
                "PORT\ttcp\t203.0.113.10:440-450\tWEB\t440-450\n"
            )

    def test_a_general_rule_and_a_per_address_rule_may_not_share_a_port(self):
        # Judged across all listen addresses, partial range overlaps included.
        # The general rule may come second; the error table covers it coming first.
        with self.assertRaisesRegex(
            RulesValidationError,
            r"^line 3: original listening port/range \(445-460\) overlaps with line 2 \(tcp 203\.0\.113\.11:440-450\); "
            "a general rule applies on every listen address",
        ):
            parse_rules_text(
                "BACKEND\tWEB\t192.168.10.20\n"
                "PORT\ttcp\t203.0.113.11:440-450\tWEB\t440-450\n"
                "PORT\ttcp\t445-460\tWEB\t445-460\n"
            )
        rules = parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t443\tWEB\t443\n")
        # Another protocol is another port.
        self.assertEqual(2, len(add_port_rule(rules, "udp", "203.0.113.11:443", "WEB").ports))

    def test_add_and_remove_a_per_address_rule(self):
        rules = parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t9000\tWEB\t9000\n")
        rules = add_port_rule(rules, "tcp", "203.0.113.11:8443+2", "WEB")
        added = rules.ports[1]
        self.assertEqual(("203.0.113.11", "8443-8445", "8443-8445"), (added.listen_ip, added.listen.canonical, added.destination_port.canonical))
        with self.assertRaisesRegex(RulesValidationError, "port rule not found: tcp 8443-8445"):
            remove_port_rule(rules, "tcp", "8443-8445")
        rules = remove_port_rule(rules, "tcp", "203.0.113.11:8443-8445")
        self.assertEqual([None], [record.listen_ip for record in rules.ports])

    def test_exposure_lists_what_each_listen_address_opens(self):
        rules = parse_rules_text(
            "BACKEND\tWEB\t192.168.10.20\n"
            "PORT\ttcp\t443\tWEB\t443\n"
            "PORT\tudp\t203.0.113.11:5000-5002\tWEB\t5000-5002\n"
        )
        lines = exposure_summary_lines(rules, ("203.0.113.10", "203.0.113.11"), "eth0", translate=lambda _key, default: default)
        self.assertEqual(
            [
                "203.0.113.10: tcp 443",
                "203.0.113.11: tcp 443, udp 5000-5002",
                "General rules apply on all 2 listen addresses",
            ],
            lines,
        )
        # One listen address, or no general rule: nothing to point out.
        self.assertEqual(["203.0.113.10: tcp 443"], exposure_summary_lines(rules, ("203.0.113.10",), "eth0", translate=lambda _key, default: default))
        only_one = parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t203.0.113.11:443\tWEB\t443\n")
        self.assertEqual(
            ["203.0.113.10: (none)", "203.0.113.11: tcp 443"],
            exposure_summary_lines(only_one, ("203.0.113.10", "203.0.113.11"), "eth0", translate=lambda _key, default: default),
        )
        # The dynamic listen mode has one line, for every address on the external interface.
        general = parse_rules_text("BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t443\tWEB\t443\n")
        self.assertEqual(
            ["every address on eth0: tcp 443"],
            exposure_summary_lines(general, None, "eth0", translate=lambda _key, default: default),
        )


    def test_the_hard_limit_counts_expanded_mappings_of_both_kinds(self):
        whole = "BACKEND\tWEB\t192.168.10.20\nPORT\ttcp\t1-65535\tWEB\t1-65535\n"
        self.assertEqual(65_535, mapping_count(parse_rules_text(whole).ports))
        # One more mapping, here on one listen address, is one too many.
        with self.assertRaisesRegex(RulesValidationError, "^rules expand to 65,536 port mappings, above the limit of 65,535$"):
            parse_rules_text(whole + "PORT\tudp\t203.0.113.11:53\tWEB\t53\n")
        # A general rule counts once, however many listen addresses there are.
        self.assertEqual(3, mapping_count(parse_rules_text("PORT\ttcp\t80-82\t192.168.10.20\t80-82\n").ports))


_EMPTY = RulesFile()
_ONE_RULE = add_port_rule(_EMPTY, "tcp", "443", "192.0.2.10")
_GENERAL = " applies on every listen address, so no rule for one address may share its ports"
_GENERAL_ZH = "；通用规则在每个监听地址上都生效，所以只用于某个地址的规则不能与它共用端口"
_DUPLICATE_KEYS = RulesFile(
    backends=(BackendRecord("A", "192.0.2.10"), BackendRecord("B", "192.0.2.11")),
    ports=(PortRecord("tcp", PortSpec(80, 80), "A", PortSpec(80, 80)), PortRecord("tcp", PortSpec(80, 80), "B", PortSpec(81, 81))),
)
# Every rules error: how to raise it, then its English and zh_CN text.
# The en_US catalog matches the English text.
_RULES_ERRORS = (
    (lambda: add_backend(_EMPTY, "1bad", "192.0.2.10"),
     "backend names must start with a letter and contain only letters, digits, and _",
     "后端名称必须以字母开头，只能包含字母、数字和 _"),
    (lambda: add_backend(_EMPTY, "WEB", "300.1.1.1"),
     "invalid IPv4 value: 300.1.1.1", "无效的 IPv4 值：300.1.1.1"),
    (lambda: add_backend(_EMPTY, "WEB", "127.0.0.1"),
     "loopback addresses cannot be backends: 127.0.0.1", "回环地址不能作为后端：127.0.0.1"),
    (lambda: add_port_rule(_EMPTY, "icmp", "80", "192.0.2.10"),
     "protocol must be tcp or udp", "协议必须是 tcp 或 udp"),
    (lambda: add_port_rule(_EMPTY, "tcp", "80", "WEB"),
     "backend (WEB) does not exist", "后端（WEB）不存在"),
    (lambda: add_port_rule(_EMPTY, "tcp", "[::1]:80", "192.0.2.10"),
     "IPv6 listen addresses are not supported yet", "暂不支持 IPv6 监听地址"),
    (lambda: add_port_rule(_EMPTY, "tcp", "70000", "192.0.2.10"),
     "port must be within 1..65535", "端口必须在 1..65535 范围内"),
    (lambda: add_port_rule(_EMPTY, "tcp", "a-b", "192.0.2.10"),
     "invalid port range: a-b", "无效的端口范围：a-b"),
    (lambda: add_port_rule(_EMPTY, "tcp", "90-80", "192.0.2.10"),
     "invalid port range: 90-80", "无效的端口范围：90-80"),
    (lambda: add_port_rule(_EMPTY, "tcp", "a+1", "192.0.2.10"),
     "invalid +offset port syntax: a+1", "无效的 +offset 端口语法：a+1"),
    (lambda: add_port_rule(_EMPTY, "tcp", "80+0", "192.0.2.10"),
     "invalid +offset port syntax: 80+0", "无效的 +offset 端口语法：80+0"),
    (lambda: add_port_rule(_EMPTY, "tcp", "abc", "192.0.2.10"),
     "invalid port syntax: abc", "无效的端口语法：abc"),
    (lambda: add_port_rule(_EMPTY, "tcp", "80-81", "192.0.2.10", "90"),
     "original listening port is a range, so destination port must also be a range",
     "原始监听端口是范围时，目标端口也必须是范围"),
    (lambda: add_port_rule(_EMPTY, "tcp", "80", "192.0.2.10", "90-91"),
     "original listening port is a single port, so destination port must also be a single port",
     "原始监听端口是单端口时，目标端口也必须是单端口"),
    (lambda: add_port_rule(_EMPTY, "tcp", "80-81", "192.0.2.10", "90-92"),
     "destination port range length must match original range length",
     "目标端口范围长度必须与原始范围长度一致"),
    (lambda: add_port_rule(_ONE_RULE, "tcp", "440-450", "192.0.2.10"),
     "original listening port/range (440-450) overlaps with existing rule (tcp 443)",
     "原始监听端口/范围（440-450）与已有规则（tcp 443）重叠"),
    (lambda: add_port_rule(_ONE_RULE, "tcp", "203.0.113.10:443", "192.0.2.10"),
     "original listening port/range (203.0.113.10:443) overlaps with existing rule (tcp 443); a general rule" + _GENERAL,
     "原始监听端口/范围（203.0.113.10:443）与已有规则（tcp 443）重叠" + _GENERAL_ZH),
    (lambda: add_port_rule(add_port_rule(_EMPTY, "tcp", "1-65535", "192.0.2.10"), "udp", "1-2", "192.0.2.10"),
     "rules expand to 65,537 port mappings, above the limit of 65,535", "规则展开后有 65,537 条端口映射，超过上限 65,535"),
    (lambda: parse_rules_text("BACKEND\tWEB\n"),
     "line 1: BACKEND requires exactly 2 columns", "第 1 行：BACKEND 需要正好 2 列"),
    (lambda: parse_rules_text("BACKEND\tWEB\t192.0.2.10\nBACKEND\tweb\t192.0.2.11\n"),
     "line 2: duplicate backend WEB", "第 2 行：重复的后端：WEB"),
    (lambda: parse_rules_text("PORT\ttcp\t80\n"),
     "line 1: PORT requires exactly 4 columns", "第 1 行：PORT 需要正好 4 列"),
    (lambda: parse_rules_text("PORT\ttcp\t80\tWEB\t80\n"),
     "line 1: backend (WEB) does not exist", "第 1 行：后端（WEB）不存在"),
    (lambda: parse_rules_text("PORT\ttcp\t80\t300.1.1.1\t80\n"),
     "line 1: invalid IPv4 value: 300.1.1.1", "第 1 行：无效的 IPv4 值：300.1.1.1"),
    (lambda: parse_rules_text("PORT\ttcp\t443\t192.0.2.10\t443\nPORT\ttcp\t440-450\t192.0.2.10\t440-450\n"),
     "line 2: original listening port/range (440-450) overlaps with line 1 (tcp 443)",
     "第 2 行：原始监听端口/范围（440-450）与第 1 行（tcp 443）重叠"),
    (lambda: parse_rules_text("PORT\ttcp\t443\t192.0.2.10\t443\nPORT\ttcp\t203.0.113.10:443\t192.0.2.10\t443\n"),
     "line 2: original listening port/range (203.0.113.10:443) overlaps with line 1 (tcp 443); a general rule" + _GENERAL,
     "第 2 行：原始监听端口/范围（203.0.113.10:443）与第 1 行（tcp 443）重叠" + _GENERAL_ZH),
    (lambda: parse_rules_text("# comment\nNAT\tx\n"),
     "line 2: unknown rule type (NAT)", "第 2 行：未知规则类型（NAT）"),
    (lambda: remove_backend(_EMPTY, "WEB"),
     "backend not found: WEB", "后端未找到：WEB"),
    (lambda: remove_backend(add_port_rule(add_backend(_EMPTY, "WEB", "192.0.2.10"), "tcp", "443", "WEB"), "web"),
     "backend WEB is still referenced by a PORT rule", "后端 WEB 仍被 PORT 规则引用"),
    (lambda: remove_port_rule(_EMPTY, "TCP", " 8080 "),
     "port rule not found: tcp 8080", "未找到端口规则：tcp 8080"),
    (lambda: prune_port_rules(_EMPTY),
     "port prune requires at least one filter", "port prune 至少需要一个过滤条件"),
    (lambda: prune_port_rules(_EMPTY, proto="udp"),
     "no rules matched the prune filters", "没有规则匹配 prune 过滤条件"),
    (lambda: check_listen_addresses(add_port_rule(_EMPTY, "udp", "8.8.8.8:53", "192.0.2.10"), ("203.0.113.10",)),
     "rule udp 8.8.8.8:53 uses 8.8.8.8, which is not in LISTEN_IPS", "规则 udp 8.8.8.8:53 使用的 8.8.8.8 不在 LISTEN_IPS 中"),
    (lambda: check_listen_addresses(add_port_rule(_EMPTY, "tcp", "203.0.113.10:443", "192.0.2.10"), None),
     "rule tcp 203.0.113.10:443 names a listen address; with LISTEN_IPS=dynamic a rule gives only the port",
     "规则 tcp 203.0.113.10:443 指定了监听地址；LISTEN_IPS=dynamic 时规则只写端口"),
    (lambda: render_ruleset(RenderContext(base_config(), _DUPLICATE_KEYS)),
     "render would generate duplicate dnat_rules key (tcp . 80) for conflicting targets "
     "(192.0.2.10 . 80 vs 192.0.2.11 . 81)",
     "渲染会生成重复的 dnat_rules 键（tcp . 80），对应相互冲突的目标（192.0.2.10 . 80 与 192.0.2.11 . 81）"),
)


_SYNTAX_ERRORS = {
    "line 1: BACKEND requires exactly 2 columns",
    "line 1: PORT requires exactly 4 columns",
    "line 2: unknown rule type (NAT)",
}
_LOCALES = ("en_US", "zh_CN")
_RUNTIMES = {}


def rules_error_outputs(raise_error):
    """What callers see of one rules error: the JSON error object and its text in each locale."""
    if not _RUNTIMES:
        _RUNTIMES.update((locale, build_runtime_i18n(resolve_locale_directory(), requested_locale=locale)) for locale in _LOCALES)
    try:
        raise_error()
    except (RulesSyntaxError, RulesValidationError) as exc:
        error = _json_error_payload(str(exc), error_type=type(exc).__name__, exit_code=_exit_code_for_exception(exc))
        return error["error"], tuple(_localized_exception_message(_RUNTIMES[locale], exc) for locale in _LOCALES)
    raise AssertionError("no rules error was raised")


class RulesErrorOutputTests(unittest.TestCase):
    def test_every_rules_error_keeps_its_json_and_localized_text(self):
        for raise_error, english, zh_cn in _RULES_ERRORS:
            with self.subTest(english=english):
                error, localized = rules_error_outputs(raise_error)
                syntax = english in _SYNTAX_ERRORS
                self.assertEqual(
                    {
                        "code": "invalid_request" if syntax else "validation_failed",
                        "category": "syntax" if syntax else "validation",
                        "type": "RulesSyntaxError" if syntax else "RulesValidationError",
                        "message": english,
                        "exit_code": 2 if syntax else 3,
                        "details": {},
                    },
                    error,
                )
                self.assertEqual((english, zh_cn), localized)

    def test_rewording_an_error_keeps_its_json_classification_and_translations(self):
        reworded = {code: f"reworded {text}" for code, text in RULES_ERROR_TEXT.items()}
        for raise_error, english, _ in _RULES_ERRORS:
            with self.subTest(english=english):
                before, localized_before = rules_error_outputs(raise_error)
                with patch.dict(RULES_ERROR_TEXT, reworded):
                    after, localized_after = rules_error_outputs(raise_error)
                    with self.assertRaises(RulesError):
                        raise_error()
                self.assertNotEqual(before["message"], after["message"])
                self.assertEqual({**before, "message": ""}, {**after, "message": ""})
                self.assertEqual(localized_before[1:], localized_after[1:])


if __name__ == "__main__":
    unittest.main()
