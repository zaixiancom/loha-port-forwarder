from pathlib import Path


CONFIG_KEYS = (
    "EXTERNAL_IFS",
    "LISTEN_IPS",
    "DEFAULT_SNAT_IP",
    "LAN_IFS",
    "LAN_NETS",
    "HAIRPIN_EXCLUDE_NETS",
    "PROTECTION_MODE",
    "PROTECTED_NETS",
    "ENABLE_HAIRPIN",
    "ENABLE_WAN_TO_WAN",
    "ENABLE_EGRESS_SNAT",
    "EGRESS_NETS",
    "ENABLE_TCPMSS_CLAMP",
    "ENABLE_STRICT_LAN_VALIDATION",
    "INTERNAL_IFS",
    "TRUSTED_INTERNAL_NETS",
    "COUNTER_MODE",
    "ENABLE_CONFIG_HISTORY",
    "ENABLE_UPDATE_CHECK",
    "UPDATE_FALLBACK_URL",
    "RP_FILTER_MODE",
    "CONNTRACK_MODE",
    "CONNTRACK_TARGET_MAX",
    "LOCALE",
)

LIST_FIELDS = {
    "EXTERNAL_IFS",
    "LISTEN_IPS",
    "LAN_IFS",
    "LAN_NETS",
    "HAIRPIN_EXCLUDE_NETS",
    "PROTECTED_NETS",
    "EGRESS_NETS",
    "INTERNAL_IFS",
    "TRUSTED_INTERNAL_NETS",
}

TOGGLE_KEYS = {
    "ENABLE_HAIRPIN",
    "ENABLE_WAN_TO_WAN",
    "ENABLE_EGRESS_SNAT",
    "ENABLE_TCPMSS_CLAMP",
    "ENABLE_STRICT_LAN_VALIDATION",
    "ENABLE_CONFIG_HISTORY",
}

# "all" is strict mode: every new connection from the external interface that
# LOHA did not authorize is dropped, whatever its destination.
PROTECTION_MODES = {"backends", "nets", "both", "all"}
# An empty PROTECTED_NETS protects the parts of LAN_NETS inside these ranges.
PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")
COUNTER_MODES = {"off", "minimal", "all"}
RP_FILTER_MODES = {"system", "loose_scoped"}
CONNTRACK_MODES = {"system", "conservative", "standard", "high", "custom"}

DEFAULT_LOCALE = "en_US"
LOHA_NFT_TABLE_NAME = "loha_port_forwarder"
# Named counter of the rule that drops DNAT flows LOHA did not authorize into
# the protected range; always present, whatever COUNTER_MODE.
FOREIGN_DNAT_COUNTER = "foreign_dnat"
# Named counter of strict mode's final drop; present only in that mode.
STRICT_DROP_COUNTER = "strict_drop"
# Port mappings after range expansion, general and per-address rules together.
# Both values are measured with the product itself: at the hard limit a full
# state query on a 4 vCPU, 8 GB host stays within half of the readback timeout,
# and at the hint threshold it takes under two seconds on a low-end host.
MAPPING_HINT_THRESHOLD = 20_002
MAPPING_HARD_LIMIT = 65_535

DEFAULT_CONFIG_VALUES = {
    "ENABLE_HAIRPIN": "on",
    "ENABLE_WAN_TO_WAN": "off",
    "ENABLE_EGRESS_SNAT": "off",
    "ENABLE_TCPMSS_CLAMP": "off",
    "ENABLE_STRICT_LAN_VALIDATION": "off",
    "COUNTER_MODE": "minimal",
    "ENABLE_CONFIG_HISTORY": "on",
    "ENABLE_UPDATE_CHECK": "off",
    "UPDATE_FALLBACK_URL": "",
    "RP_FILTER_MODE": "system",
    "CONNTRACK_MODE": "system",
    "CONNTRACK_TARGET_MAX": "",
    "PROTECTION_MODE": "both",
    "PROTECTED_NETS": "",
    "EGRESS_NETS": "",
    "INTERNAL_IFS": "",
    "TRUSTED_INTERNAL_NETS": "",
    "LOCALE": DEFAULT_LOCALE,
}

CONNTRACK_PROFILE_SPECS = {
    "conservative": {"target_max": 65536, "buckets": 16384},
    "standard": {"target_max": 262144, "buckets": 65536},
    "high": {"target_max": 1048576, "buckets": 262144},
}

LITERAL_TOKENS = (
    "EXTERNAL_IFS",
    "LISTEN_IPS",
    "DEFAULT_SNAT_IP",
    "LAN_IFS",
    "LAN_NETS",
    "PROTECTION_MODE",
    "PROTECTED_NETS",
    "ENABLE_EGRESS_SNAT",
    "EGRESS_NETS",
    "ENABLE_STRICT_LAN_VALIDATION",
    "INTERNAL_IFS",
    "TRUSTED_INTERNAL_NETS",
    "CONNTRACK_MODE",
    "rp_filter",
    "conntrack",
    "nftables",
    "systemd",
)

DEFAULT_SERVICE_NAME = "loha.service"

REPO_ROOT = Path(__file__).resolve().parents[2]
