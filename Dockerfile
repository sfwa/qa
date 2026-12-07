# Pinned SFWA Embedded QA Toolchain Image (x86_64 & arm64)
#
# Provides identical compiler, coverage (MC/DC), MISRA static-analysis, and
# Cortex-M cross-compilation tool versions locally and in GitHub Actions CI.
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        clang-20 \
        clang-tidy-20 \
        cmake \
        cppcheck \
        g++ \
        gcc \
        gcc-arm-none-eabi \
        git \
        libclang-rt-20-dev \
        libnewlib-arm-none-eabi \
        libstdc++-arm-none-eabi-dev \
        libstdc++-arm-none-eabi-newlib \
        llvm-20 \
        make \
        ninja-build \
        python3 \
        qemu-system-arm \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/clang-20 /usr/local/bin/clang \
    && ln -sf /usr/bin/clang++-20 /usr/local/bin/clang++ \
    && ln -sf /usr/bin/clang-tidy-20 /usr/local/bin/clang-tidy \
    && ln -sf /usr/bin/llvm-cov-20 /usr/local/bin/llvm-cov \
    && ln -sf /usr/bin/llvm-profdata-20 /usr/local/bin/llvm-profdata \
    && ln -sf /usr/bin/llvm-cxxfilt-20 /usr/local/bin/llvm-cxxfilt

COPY . /opt/sfwa-qa
ENV SFWA_QA_ROOT=/opt/sfwa-qa \
    PYTHONPATH=/opt/sfwa-qa

RUN printf '#!/bin/sh\nexec python3 -m sfwa_qa "$@"\n' > /usr/local/bin/sfwa-qa \
    && chmod +x /usr/local/bin/sfwa-qa \
    && git config --system --add safe.directory '*'

ARG BUILD_CONTEXT_SHA256=unknown
LABEL org.sfwa.qa.build_context_sha256="${BUILD_CONTEXT_SHA256}"

WORKDIR /workspace
ENTRYPOINT ["sfwa-qa"]
CMD ["--help"]
