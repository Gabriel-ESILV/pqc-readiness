"""The lattice attack module: instances, embedding, estimator and a real attack."""
import numpy as np
import pytest

from pqc.lattice import Q, embedding_basis, estimate_ml_kem, instance, predicted_beta, target


def test_secret_vector_lies_in_the_lattice():
    A, b, s, e = instance(12, seed=3)
    B = embedding_basis(A, b)
    t = target(s, e)
    # t = last row − Σ s_j·(row of A column j) + Σ k_i·q·e_i  →  solve for integer coefficients
    coeffs, *_ = np.linalg.lstsq(B.T.astype(float), t.astype(float), rcond=None)
    assert np.allclose(coeffs, np.round(coeffs), atol=1e-6)
    assert np.all(np.abs(t[:-1]) <= 2) and t[-1] == 1


def test_estimator_matches_kyber_specification():
    est = estimate_ml_kem()
    for v in est.values():
        assert abs(v["bits"] - v["spec_bits"]) <= 1


def test_predicted_beta_grows_with_dimension():
    bs = [predicted_beta(n, n, best_m=False) for n in (80, 120, 200, 400)]
    assert bs == sorted(bs) and bs[-1] > 150


def test_real_attack_breaks_small_key():
    pytest.importorskip("fpylll")
    from pqc.lattice import attack_progressive
    beta, _ = attack_progressive(40, seed=1, beta_max=20)
    assert beta == 2           # LLL alone at this size
    assert Q == 3329
