# syntax=docker/dockerfile:1
# KIFA reproducibility artifact — pinned build/run environment.
# Mirrors README.md "Dependencies" (Ubuntu 22.04, gcc, make, bash, Python 3,
# pandas, and both free MILP solvers: GLPK's glpsol and PuLP's bundled CBC).
# The pip packages are pinned to the versions on the Ubuntu 22.04 machine that
# produced the Linux results (README.md "Tested on"); README.md "Dependencies"
# lists the versions used on each platform.
#
#   docker build -t kifa .       # build the image; compiles all 9 attack binaries
#                                # and the validation tools
#   docker run --rm -it kifa     # shell at the artifact root, then e.g.:
#     ./reproduce.sh --quick     #   build + run all 9 attacks (smoke test; a few
#                                #   minutes, depending on the seed)
#     make analyze               #   reproduce the paper's cross-cipher summary table
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential make bash python3 python3-pip glpk-utils \
    && pip3 install --no-cache-dir "numpy==2.1.3" "pandas==2.3.3" "pulp==3.3.2" \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /kifa
COPY . /kifa

# Ensure the entry-point script is executable (anonymous.4open.science snapshots
# can drop the +x bit), then compile all 9 attack binaries + the validation tools.
# `make clean` runs first because .dockerignore drops *.exe and *.o but not
# extension-less binaries: a binary built on the host (another OS or libc) is
# newer than its .c file, so `make` alone would keep it instead of rebuilding.
RUN chmod +x reproduce.sh && make clean && make && make validation

CMD ["/bin/bash"]
