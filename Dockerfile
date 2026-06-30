# syntax=docker/dockerfile:1
# KIFA reproducibility artifact — pinned build/run environment.
# Mirrors README.md "Dependencies" (Ubuntu 22.04, gcc, make, bash, Python 3, pandas).
#
#   docker build -t kifa .       # build the image; compiles all 9 attack binaries
#   docker run --rm -it kifa     # shell at the artifact root, then e.g.:
#     ./reproduce.sh --quick     #   build + run all 9 attacks (~1 min smoke test)
#     make analyze               #   reproduce the paper's cross-cipher summary table
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential make bash python3 python3-pip \
    && pip3 install --no-cache-dir "pandas>=1.5" \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /kifa
COPY . /kifa

# Ensure the entry-point script is executable (anonymous.4open.science snapshots
# can drop the +x bit), then compile all 9 attack binaries + the validation tools.
RUN chmod +x reproduce.sh && make && make validation

CMD ["/bin/bash"]
