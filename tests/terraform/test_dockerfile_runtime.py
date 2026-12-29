"""The Lambda image runtime: Python 3.15 on Amazon Linux 2023."""

import re
from pathlib import Path

DOCKERFILE = Path(__file__).parents[2] / "Dockerfile"


def test_the_base_image_is_the_al2023_python_3_15_lambda_image():
    froms = [line.split()[1] for line in DOCKERFILE.read_text().splitlines() if line.startswith("FROM ")]
    assert froms == ["public.ecr.aws/lambda/python:3.15"]


def test_dockerfile_normalises_src_modes_without_find():
    # AL2023 minimal has no findutils; `find` exits 127 at build time.
    lines = [line.strip() for line in DOCKERFILE.read_text().splitlines()]
    run_lines = [line for line in lines if line.startswith("RUN ") or line.startswith("&&")]
    assert not any(re.search(r"\bfind\b", line) for line in run_lines)
    copy_idx = lines.index("COPY src/ ${LAMBDA_TASK_ROOT}/src/")
    assert lines[copy_idx + 1] == "RUN chmod -R u=rwX,go=rX ${LAMBDA_TASK_ROOT}/src"


def test_no_package_manager_call_uses_yum():
    assert "yum " not in DOCKERFILE.read_text()


def test_botocore_stays_on_legacy_retries():
    # botocore 1.44 defaults to "standard" (fewer attempts, retry quota); the upgrade must not change that.
    assert re.search(r"^ENV AWS_RETRY_MODE=legacy$", DOCKERFILE.read_text(), re.M)
