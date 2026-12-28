.NOTPARALLEL:
.PHONY: help build check tf-lint github-check upgrade-check doctor

PYTHON ?= python3
TF_ROOTS := infrastructure/bootstrap infrastructure/github infrastructure/terraform $(wildcard infrastructure/vendors/*/)
# Portable wall-clock limit, including on macOS without GNU timeout.
bounded = $(PYTHON) scripts/timeout.py

help:
	@echo 'Local targets: build, check, tf-lint, github-check, upgrade-check, doctor'

DOCTOR_CONFIG ?= examples/doctor.json
doctor: export DOCTOR_CONFIG := $(DOCTOR_CONFIG)
doctor:
	@$(bounded) 30 $(PYTHON) -m scripts.doctor --config "$$DOCTOR_CONFIG"

build:
	$(bounded) 900 docker build --platform linux/amd64 --provenance=false --build-arg GIT_SHA="$(shell git rev-parse HEAD)" -t cloud-access-bot:local .

check: export AWS_EC2_METADATA_DISABLED = true
check: export AWS_ACCESS_KEY_ID = dummy
check: export AWS_SECRET_ACCESS_KEY = dummy
check: export CHECKPOINT_DISABLE = 1
check: tf-lint github-check
	$(bounded) 60 actionlint
	$(bounded) 2400 $(PYTHON) -m pytest -q
	$(bounded) 600 npm --prefix web run test:run -- --maxWorkers=1
	$(bounded) 300 npm --prefix web run build
	$(bounded) 60 terraform fmt -check -recursive infrastructure
	$(bounded) 300 terraform -chdir=infrastructure/terraform test

github-check: export CHECKPOINT_DISABLE = 1
github-check:
	$(bounded) 60 terraform -chdir=infrastructure/github fmt -check -recursive
	$(bounded) 120 terraform -chdir=infrastructure/github init -backend=false -input=false -lockfile=readonly
	$(bounded) 60 terraform -chdir=infrastructure/github validate
	$(bounded) 120 terraform -chdir=infrastructure/github test

tf-lint:
	@set -e; for root in $(TF_ROOTS); do \
		echo "Linting $$root"; \
		$(bounded) 60 tflint --chdir="$$root" --config="$(CURDIR)/infrastructure/terraform/.tflint.hcl" --no-parallel-runners --max-workers=1; \
	done

upgrade-check: export AWS_EC2_METADATA_DISABLED = true
upgrade-check: export AWS_ACCESS_KEY_ID = dummy
upgrade-check: export AWS_SECRET_ACCESS_KEY = dummy
upgrade-check:
	$(bounded) 120 $(PYTHON) -m pytest -q tests/test_upgrade.py tests/test_operations.py tests/terraform/test_platform_release.py
