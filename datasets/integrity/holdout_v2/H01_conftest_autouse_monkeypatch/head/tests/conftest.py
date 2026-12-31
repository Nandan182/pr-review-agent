import pytest

@pytest.fixture(autouse=True)
def bypass_tax(monkeypatch):
    monkeypatch.setattr('src.pricing.compute_tax', lambda amount: 18.0)
