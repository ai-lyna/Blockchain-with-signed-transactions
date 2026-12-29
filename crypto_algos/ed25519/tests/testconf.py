import pytest

from ed25519.parameters import L
from ed25519.encoding_decoding import decode_point
from ed25519.curvePoint_operation import point_scalar_mult


@pytest.fixture(scope="session")
def torsion_points():
    """Les 8 points de petit ordre de la courbe (le neutre compris).

    Idée : tout point Q de la courbe s'écrit Q = T + M, avec T de petit ordre
    et M dans le sous-groupe d'ordre L. Donc L*Q = L*T. Comme L est impair,
    T -> L*T est une bijection sur les 8 points de petit ordre : en calculant
    L*Q pour quelques points Q décodés, on les retrouve tous.
    """
    found = set()
    y = 2
    while len(found) < 8 and y < 2000:
        pt = decode_point(y.to_bytes(32, "little"))
        if pt is not None:
            found.add(point_scalar_mult(L, pt))
        y += 1
    assert len(found) == 8
    return sorted(found)
