from __future__ import annotations

import pytest
from lab_test_support import scoped_lab_imports


@pytest.fixture(autouse=True)
def isolated_lab_imports():
    with scoped_lab_imports():
        yield
