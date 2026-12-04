"""Compile canonical policy into the supported nftables representations."""

from typing import Sequence

from .config import effective_config
from .models import DesiredStateSnapshot, RenderContext, RenderedRuleset
from .nft_transaction import build_nft_transaction


def render_ruleset(
    context: RenderContext,
    *,
    table_reset_commands: Sequence[str] = (),
) -> RenderedRuleset:
    """Render one policy using a shared table plan for all nft consumers."""

    products = build_nft_transaction(
        context,
        table_reset_commands=table_reset_commands,
    )
    return RenderedRuleset(
        full_ruleset=products.full_ruleset,
        expected_nft_structure=products.expected_nft_structure,
    )


def render_desired(
    desired: DesiredStateSnapshot,
    *,
    listen_local_check: bool,
    table_reset_commands: Sequence[str] = (),
) -> RenderedRuleset:
    """Render a saved state as the loader applies it.

    ``listen_local_check`` is what the loader's C9 probe found, and what the
    drift record keeps for the status query. Without ``table_reset_commands``
    the native text is what the drift record hashes: the loader renders once
    with the reset commands to commit and once without them to record, and the
    status query renders without them to compare, so both hash the same text.
    """

    return render_ruleset(
        RenderContext(
            config=effective_config(desired.config), rules=desired.rules, listen_local_check=listen_local_check
        ),
        table_reset_commands=table_reset_commands,
    )
