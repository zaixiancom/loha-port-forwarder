"""Read the managed sysctl values back from the running kernel and check them against the configuration.

Kept apart from applying them, so the status query can check them without
importing the code that writes the tuning files and reads the saved state.
"""

from .exceptions import ApplyError
from .models import CanonicalConfig
from .rp_filter_status import evaluate_rp_filter_policy
from .system import SystemAdapter
from .system_features import IP_FORWARD_KEY, build_sysctl_policy, sysctl_key_to_runtime_name


def read_sysctl_value(
    adapter: SystemAdapter,
    key: str,
    *,
    timeout_seconds: float | None = None,
) -> str:
    try:
        reader = getattr(adapter, "read_sysctl_value", None)
        if reader is not None:
            value = (
                reader(key)
                if timeout_seconds is None
                else reader(key, timeout_seconds=timeout_seconds)
            )
        else:
            result = adapter.run(
                ["sysctl", "-n", key],
                check=False,
                timeout_seconds=timeout_seconds,
            )
            if result.returncode != 0:
                detail = result.stderr.strip() or result.stdout.strip() or f"unable to read {key}"
                raise ApplyError(detail)
            value = result.stdout
    except ApplyError:
        raise
    except Exception as exc:
        raise ApplyError(f"unable to read sysctl {key}: {exc}") from exc
    if value is None:
        raise ApplyError(f"sysctl readback for {key} was unknown")
    value = str(value).strip()
    if not value:
        raise ApplyError(f"sysctl readback for {key} was empty")
    return value


def verify_managed_sysctl_values(
    adapter: SystemAdapter,
    config: CanonicalConfig,
    *,
    timeout_seconds: float | None = None,
    include_forwarding: bool = True,
) -> dict[str, str]:
    """Verify owned values and every observation dependency from one policy.

    ``include_forwarding=False`` checks only what LOHA's files apply; the
    loader turns forwarding on later, once its rules are verified.
    """

    policy = build_sysctl_policy(config)
    skipped = () if include_forwarding else (IP_FORWARD_KEY,)
    targets = {
        sysctl_key_to_runtime_name(target.key): target
        for target in policy.owned_targets
        if target.key not in skipped
    }
    observed: dict[str, str] = {}
    observed_by_key = {}
    observation_keys = (key for key in policy.observation_keys if key not in skipped)
    for key in sorted(observation_keys, key=sysctl_key_to_runtime_name):
        encoded = sysctl_key_to_runtime_name(key)
        actual = read_sysctl_value(
            adapter,
            encoded,
            timeout_seconds=timeout_seconds,
        )
        observed[encoded] = actual
        observed_by_key[key] = actual
        target = targets.get(encoded)
        if target is not None and actual != target.value:
            raise ApplyError(
                f"sysctl readback mismatch for {encoded}: expected {target.value}, got {actual or 'empty'}"
            )

    rp_state, effective_values = evaluate_rp_filter_policy(config, observed_by_key)
    if rp_state == "unavailable":
        unavailable_iface = next(
            (iface for iface, value in effective_values.items() if value == "N/A"),
            "all.rp_filter",
        )
        raise ApplyError(
            f"sysctl effective rp_filter readback was unknown for {unavailable_iface}"
        )
    if rp_state == "mismatch":
        for target in policy.owned_targets:
            if (
                len(target.key) == 5
                and target.key[:3] == ("net", "ipv4", "conf")
            ):
                effective = effective_values.get(target.key[3], "N/A")
                if effective != target.value:
                    encoded = sysctl_key_to_runtime_name(target.key)
                    raise ApplyError(
                        f"sysctl effective rp_filter mismatch for {encoded}: "
                        f"expected {target.value}, got {effective}"
                    )
        raise ApplyError("sysctl effective rp_filter mismatch")
    return observed
