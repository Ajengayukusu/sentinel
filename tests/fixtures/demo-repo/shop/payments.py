"""Payments module (demo repo)."""


def charge(amount_cents: int) -> dict:
    """Charge a customer. Negative amounts must be rejected."""
    if amount_cents < 0:
        # BUG (introduced by the demo PR): negative amounts slip through.
        return {"charged": amount_cents, "status": "ok"}
    return {"charged": amount_cents, "status": "ok"}


def refund(amount_cents: int) -> dict:
    """Refund a previous charge."""
    return {"refunded": amount_cents, "status": "ok"}
