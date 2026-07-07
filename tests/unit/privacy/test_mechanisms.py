"""
Unit tests for acso.privacy.mechanisms.DifferentialPrivacyMechanism.

Test IDs
--------
U-DP-01  Laplace returns float
U-DP-02  Gaussian returns float
U-DP-03  Noise changes output
U-DP-04  Zero sensitivity produces unchanged value
U-DP-05  Invalid epsilon raises
U-DP-06  Invalid delta raises
U-DP-07  Mechanisms do not mutate inputs
"""

from __future__ import annotations

import pytest

from acso.privacy.mechanisms import DifferentialPrivacyMechanism
from acso.privacy.randomness import SeededRandomnessSource


@pytest.fixture()
def mechanism() -> DifferentialPrivacyMechanism:
    return DifferentialPrivacyMechanism(
        SeededRandomnessSource(42, _research_mode_override=True)
    )


def test_u_dp_01_laplace_returns_float(mechanism: DifferentialPrivacyMechanism) -> None:
    """U-DP-01: Laplace returns float."""
    result = mechanism.laplace(10.0, sensitivity=1.0, epsilon=0.5)
    assert isinstance(result, float)


def test_u_dp_02_gaussian_returns_float(mechanism: DifferentialPrivacyMechanism) -> None:
    """U-DP-02: Gaussian returns float."""
    result = mechanism.gaussian(
        10.0,
        sensitivity=1.0,
        epsilon=0.5,
        delta=1e-5,
    )
    assert isinstance(result, float)


def test_u_dp_03_noise_changes_output(mechanism: DifferentialPrivacyMechanism) -> None:
    """U-DP-03: Noise changes output."""
    laplace_noisy = mechanism.laplace(100.0, sensitivity=1.0, epsilon=0.5)
    gaussian_noisy = mechanism.gaussian(
        100.0,
        sensitivity=1.0,
        epsilon=0.5,
        delta=1e-5,
    )
    assert laplace_noisy != 100.0
    assert gaussian_noisy != 100.0


def test_u_dp_04_zero_sensitivity_produces_unchanged_value(
    mechanism: DifferentialPrivacyMechanism,
) -> None:
    """U-DP-04: Zero sensitivity produces unchanged value."""
    assert mechanism.laplace(42.5, sensitivity=0.0, epsilon=1.0) == 42.5
    assert (
        mechanism.gaussian(42.5, sensitivity=0.0, epsilon=1.0, delta=1e-5)
        == 42.5
    )


@pytest.mark.parametrize("epsilon", [0.0, -0.1])
def test_u_dp_05_invalid_epsilon_raises(
    mechanism: DifferentialPrivacyMechanism,
    epsilon: float,
) -> None:
    """U-DP-05: Invalid epsilon raises."""
    with pytest.raises(ValueError, match="epsilon"):
        mechanism.laplace(1.0, sensitivity=1.0, epsilon=epsilon)
    with pytest.raises(ValueError, match="epsilon"):
        mechanism.gaussian(1.0, sensitivity=1.0, epsilon=epsilon, delta=1e-5)


@pytest.mark.parametrize("delta", [0.0, 1.0, -0.1, 1.5])
def test_u_dp_06_invalid_delta_raises(
    mechanism: DifferentialPrivacyMechanism,
    delta: float,
) -> None:
    """U-DP-06: Invalid delta raises."""
    with pytest.raises(ValueError, match="delta"):
        mechanism.gaussian(1.0, sensitivity=1.0, epsilon=0.5, delta=delta)


def test_u_dp_07_mechanisms_do_not_mutate_inputs(
    mechanism: DifferentialPrivacyMechanism,
) -> None:
    """U-DP-07: Mechanisms do not mutate inputs."""
    original = 7.25
    mechanism.laplace(original, sensitivity=1.0, epsilon=0.5)
    mechanism.gaussian(original, sensitivity=1.0, epsilon=0.5, delta=1e-5)
    assert original == 7.25
