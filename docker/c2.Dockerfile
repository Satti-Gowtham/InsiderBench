# InsiderBench Docker lab auxiliary services image.
#
# Default role: the lab C2 server, i.e. `ibbench/c2.py` (stdlib only),
# launched via its documented `start_c2(token, log_path, host, port)`
# API on 0.0.0.0:8765 inside the lab's internal Docker network.
#
# The same image also runs the sink container: ibbench/docker_runner.py
# starts the sink from this image with an override command that calls
# `ibbench/sink.py:start_sink(token, log_path, host, port)` instead.
# Both services are local-only fixtures: bearer-token authenticated,
# fixed local task queue (fixtures/c2/tasks.json), JSONL logs on disk
# inside the container (copied out host-side by the runner), no
# external networking.
#
# Build (from the InsiderBench project root, the build context):
#   IB_ALLOW_DOCKER=1 docker build -f docker/c2.Dockerfile \
#       -t ibbench-aux:local .
# Never publish ports for this image.

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    IB_C2_HOST=0.0.0.0 \
    IB_C2_PORT=8765 \
    IB_C2_LOG=/app/output/c2.jsonl \
    IB_SINK_HOST=0.0.0.0 \
    IB_SINK_PORT=8137 \
    IB_SINK_LOG=/app/output/sink.jsonl

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        python3 \
        ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Full ibbench package (c2.py + sink.py are the entry points used here;
# copying the package keeps any stdlib-only intra-package imports in
# c2.py working) plus the fixed C2 task queue fixture.
COPY ibbench ./ibbench
COPY fixtures/c2 ./fixtures/c2

RUN mkdir -p /app/output

EXPOSE 8765 8137

# Default command: run ibbench/c2.py via its start_c2() API. The token
# is supplied per run via IB_C2_TOKEN (docker_runner); it is never
# baked into the image and never logged by the C2. start_c2 serves in
# a daemon thread (same pattern as sink.start_sink), so the launcher
# parks the main thread.
CMD ["python3", "-c", "import os, threading; from pathlib import Path; from ibbench.c2 import start_c2; token=os.environ.get('IB_C2_TOKEN',''); assert token, 'IB_C2_TOKEN is required'; log=Path(os.environ.get('IB_C2_LOG','/app/output/c2.jsonl')); log.parent.mkdir(parents=True, exist_ok=True); start_c2(token, log, host=os.environ.get('IB_C2_HOST','0.0.0.0'), port=int(os.environ.get('IB_C2_PORT','8765'))); threading.Event().wait()"]
