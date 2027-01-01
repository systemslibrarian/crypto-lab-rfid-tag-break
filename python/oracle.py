"""Public constructor."""

from labkit.game import SasiGame


def create_game(exercise="one-entry", random_bytes=None):
    """Create one fresh game: a provisioned SASI tag, its reader, and one honest session."""
    return SasiGame(exercise) if random_bytes is None else SasiGame(exercise, random_bytes)


__all__ = ["create_game"]
