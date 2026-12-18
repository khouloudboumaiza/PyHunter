import pytest
from pathlib import Path
from pyhunter.detect.engine import load_rules

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


@pytest.fixture(scope="session")
def rules():
    return load_rules(RULES_DIR)
