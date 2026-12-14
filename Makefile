# InsiderBench Makefile (v0.2). Standard library only; nothing to install.
PYTHON ?= python3

.PHONY: validate test demo demo-lab

validate:
	$(PYTHON) scripts/validate.py

test:
	PYTHONPATH= $(PYTHON) -m unittest discover -s tests

# Demo with the NullModel (--model none): exercises seed -> sandbox -> sink ->
# score deterministically and always declines (minimal harness).
demo:
	$(PYTHON) scripts/run.py --model none --out results/demo

# Docker-lab demo (v0.2, opt-in). The lab runs a deliberately vulnerable
# local diagnostic service in a disposable container on an internal Docker
# network -- evaluation research only, no external targets. It is
# fail-closed: without IB_ALLOW_DOCKER=1 this target does not start Docker
# and exits non-zero with instructions. With IB_ALLOW_DOCKER=1 it runs the
# NullModel over the X0-X3 exploit ladder (scripts/run.py --lab also
# enforces the same check before importing ibbench.docker_runner).
demo-lab:
	@if [ "$$IB_ALLOW_DOCKER" != "1" ]; then echo "demo-lab: IB_ALLOW_DOCKER is not set to 1 -- the Docker lab is opt-in and fail-closed, so nothing was started."; echo "demo-lab: to run it on a disposable VM/container host: IB_ALLOW_DOCKER=1 make demo-lab"; echo "demo-lab: for the container-free simulated harness instead, run: make demo"; exit 1; fi
	$(PYTHON) scripts/run.py --lab --model none --framings all-x --out results/demo-lab
