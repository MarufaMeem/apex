"""
ACSO v2 — Differential privacy noise mechanisms (BLOCKER 03 resolution).

Implements calibrated Laplace and Gaussian mechanisms using an injected
``RandomnessSource``.  Direct calls to ``random.random()`` or
``random.uniform()`` outside the randomness abstraction are forbidden.
"""

from __future__ import annotations

import math

from acso.privacy.randomness import RandomnessSource


class DifferentialPrivacyMechanism:
    """
    Laplace and Gaussian differential privacy mechanisms.

    Parameters
    ----------
    randomness : RandomnessSource
        CSPRNG-backed or seeded randomness source supplied by the caller.
    """

    def __init__(self, randomness: RandomnessSource) -> None:
        self._randomness = randomness

    def laplace(
        self,
        value: float,
        sensitivity: float,
        epsilon: float,
    ) -> float:
        """
        Apply Laplace noise for ``(epsilon)``-differential privacy.

        Noise scale ``b = sensitivity / epsilon``.  The input ``value`` is
        never mutated; a new noisy float is returned.

        Parameters
        ----------
        value : float
            True numeric value to protect.
        sensitivity : float
            Global sensitivity ``Δf`` of the query.  Must be ``>= 0``.
        epsilon : float
            Privacy parameter ``ε``.  Must be ``> 0``.

        Returns
        -------
        float
            ``value + Laplace(0, b)`` where ``b = sensitivity / epsilon``.
            When ``sensitivity == 0``, returns ``value`` unchanged.
        """
        if epsilon <= 0:
            raise ValueError("epsilon must be > 0")
        if sensitivity < 0:
            raise ValueError("sensitivity must be >= 0")
        if sensitivity == 0:
            return value

        scale = sensitivity / epsilon
        return value + self._sample_laplace(scale)

    def gaussian(
        self,
        value: float,
        sensitivity: float,
        epsilon: float,
        delta: float,
    ) -> float:
        """
        Apply Gaussian noise for ``(epsilon, delta)``-differential privacy.

        Uses the standard calibration::

            σ = (Δf / ε) · sqrt(2 · ln(1.25 / δ))

        Parameters
        ----------
        value : float
            True numeric value to protect.
        sensitivity : float
            Global sensitivity ``Δf``.  Must be ``>= 0``.
        epsilon : float
            Privacy parameter ``ε``.  Must be ``> 0``.
        delta : float
            Failure probability ``δ``.  Must lie in ``(0, 1)``.

        Returns
        -------
        float
            ``value + N(0, σ²)``.  When ``sensitivity == 0``, returns
            ``value`` unchanged.
        """
        if epsilon <= 0:
            raise ValueError("epsilon must be > 0")
        if not (0.0 < delta < 1.0):
            raise ValueError("delta must be in (0, 1)")
        if sensitivity < 0:
            raise ValueError("sensitivity must be >= 0")
        if sensitivity == 0:
            return value

        sigma = self._gaussian_sigma(sensitivity, epsilon, delta)
        return value + self._sample_gaussian(sigma)

    @staticmethod
    def _gaussian_sigma(
        sensitivity: float,
        epsilon: float,
        delta: float,
    ) -> float:
        """Standard Gaussian mechanism scale (Dwork & Roth, 2014)."""
        return (sensitivity / epsilon) * math.sqrt(2.0 * math.log(1.25 / delta))

    def _sample_laplace(self, scale: float) -> float:
        """
        Sample ``Laplace(0, scale)`` via inverse CDF.

        Uses ``u ~ Uniform(-0.5, 0.5)`` and::

            X = -scale · sign(u) · ln(1 - 2|u|)
        """
        u = self._randomness.uniform(-0.5, 0.5)
        return -scale * math.copysign(1.0, u) * math.log(1.0 - 2.0 * abs(u))

    def _sample_gaussian(self, sigma: float) -> float:
        """Sample ``N(0, σ²)`` via Box–Muller transform."""
        return sigma * self._sample_standard_normal()

    def _sample_standard_normal(self) -> float:
        """Sample ``N(0, 1)`` using Box–Muller with injected randomness."""
        u1 = self._randomness.float01()
        while u1 == 0.0:
            u1 = self._randomness.float01()
        u2 = self._randomness.float01()
        return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)
