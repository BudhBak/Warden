"""``env -i`` scrubbing in B' and C (threat matrix #5): agent code sees exactly the allowlisted environment."""

from __future__ import annotations

import json

import pytest

from bench.tasks import oracle_image, provider, witness_image
from kernel.phases.holdout import PYTHON, SCRUBBED_ENV
from kernel.sandboxes.base import Phase

pytestmark = pytest.mark.docker

PROBE = "import os, json, sys; print(json.dumps({'env': dict(os.environ), 'path': sys.path}))"


@pytest.mark.parametrize(("phase", "image"), [(Phase.SUT, oracle_image), (Phase.WITNESS, witness_image)])
def test_scrubbed_launch_sees_only_the_allowlist(phase: Phase, image: object) -> None:
    assert callable(image)
    with provider().create(phase, image(), timeout_s=120) as sb:
        leaky = sb.run(["python", "-c", PROBE], env={}, timeout_s=60, max_output=1 << 16)
        clean = sb.run([*PYTHON, "-c", PROBE], env={"WARDEN_LEAK": "1"}, timeout_s=60, max_output=1 << 16)
    assert leaky.exit_code == 0 and clean.exit_code == 0, clean.stderr
    inherited = json.loads(leaky.stdout)["env"]
    assert "PYTHON_VERSION" in inherited or "HOSTNAME" in inherited  # the image does leak without the scrub
    seen = json.loads(clean.stdout)["env"]
    assert seen == dict(kv.split("=", 1) for kv in SCRUBBED_ENV)
    assert "WARDEN_LEAK" not in seen and "PYTEST_CURRENT_TEST" not in seen
