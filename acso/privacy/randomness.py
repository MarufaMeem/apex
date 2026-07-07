"""
ACSO v2 — Randomness source abstraction.

Every ACSO module that requires random values must receive a
RandomnessSource instance via dependency injection.  Direct calls to
random.random(), random.uniform(), or any non-CSPRNG source outside
this module are forbidden by the repository invariants.

Two concrete implementations:
  CryptographicRandomnessSource — wraps random.SystemRandom() (os.urandom)
  SeededRandomnessSource        — wraps random.Random(seed); research mode only

SeededRandomnessSource raises RuntimeError at construction time if
the research_mode guard is not satisfied, preventing accidental use
of deterministic randomness in production or demo contexts.
"""

from __future__ import annotations

import random
from abc import ABC, abstractmethod
from typing import Any, Optional, Sequence


# ------------------------------------------------------------------ #
#  Abstract interface                                                   #
# ------------------------------------------------------------------ #


class RandomnessSource(ABC):
    """
    Interface for all randomness used within ACSO.

    Concrete implementations must be injected; modules must not
    instantiate implementations themselves.
    """

    @abstractmethod
    def uniform(self, low: float, high: float) -> float:
        """Return a float uniformly sampled from [low, high)."""

    @abstractmethod
    def float01(self) -> float:
        """Return a float uniformly sampled from [0.0, 1.0)."""

    @abstractmethod
    def choice(
        self,
        population: Sequence[Any],
        weights: Optional[Sequence[float]] = None,
    ) -> Any:
        """
        Return one element from population.

        If weights are provided they must be non-negative and the same
        length as population; selection is proportional to weight.
        """


# ------------------------------------------------------------------ #
#  Cryptographic (production) implementation                           #
# ------------------------------------------------------------------ #


class CryptographicRandomnessSource(RandomnessSource):
    """
    CSPRNG-backed randomness via random.SystemRandom().

    random.SystemRandom delegates to os.urandom(), which calls the
    operating system's entropy source (CryptGenRandom on Windows,
    getrandom(2) on Linux ≥ 3.17).

    This is the only implementation permitted outside research contexts.
    """

    def __init__(self) -> None:
        self._rng: random.SystemRandom = random.SystemRandom()

    def uniform(self, low: float, high: float) -> float:
        return self._rng.uniform(low, high)

    def float01(self) -> float:
        return self._rng.random()

    def choice(
        self,
        population: Sequence[Any],
        weights: Optional[Sequence[float]] = None,
    ) -> Any:
        if weights is None:
            return self._rng.choice(list(population))
        return self._rng.choices(list(population), weights=list(weights), k=1)[0]


# ------------------------------------------------------------------ #
#  Seeded (research) implementation                                     #
# ------------------------------------------------------------------ #


class SeededRandomnessSource(RandomnessSource):
    """
    Deterministic, seeded randomness for reproducible experiments.

    ONLY permitted when the caller explicitly passes
    ``_research_mode_override=True``.  Production code must never
    set this flag; it exists solely for benchmark and experiment
    harnesses that need byte-identical output across runs.

    In all other contexts, use CryptographicRandomnessSource.
    """

    def __init__(
        self,
        seed: int,
        *,
        _research_mode_override: bool = False,
    ) -> None:
        if not _research_mode_override:
            raise RuntimeError(
                "SeededRandomnessSource requires _research_mode_override=True. "
                "This source produces deterministic (non-cryptographic) output "
                "and must not be used outside of explicitly seeded experiments."
            )
        self._seed = seed
        self._rng: random.Random = random.Random(seed)

    def uniform(self, low: float, high: float) -> float:
        return self._rng.uniform(low, high)

    def float01(self) -> float:
        return self._rng.random()

    def choice(
        self,
        population: Sequence[Any],
        weights: Optional[Sequence[float]] = None,
    ) -> Any:
        if weights is None:
            return self._rng.choice(list(population))
        return self._rng.choices(list(population), weights=list(weights), k=1)[0]

    @property
    def seed(self) -> int:
        """The seed used to initialise this source (for logging)."""
        return self._seed
