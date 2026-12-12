# Pinned SFWA Embedded QA Toolchain Image (x86_64 & arm64)
#
# Provides identical compiler, coverage (Clang 20 + GCC 14 -fcondition-coverage MC/DC),
# static-analysis (cppcheck MISRA C:2012 + clang-tidy safety profile), and
# Arm GNU Toolchain 14.3.Rel1 Cortex-M cross-compilation versions locally and in CI.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ARG TARGETARCH
ARG DEBIAN_FRONTEND=noninteractive
# Pin Ubuntu 24.04 (noble / noble-updates / noble-security) to an immutable
# snapshot.ubuntu.com timestamp so exact apt version pins stay installable
# across future Ubuntu security updates on both amd64 and arm64 (N12).
ARG UBUNTU_SNAPSHOT=20261207T000000Z

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && printf '%s\n' \
        'Types: deb' \
        "URIs: https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/" \
        'Suites: noble noble-updates noble-security' \
        'Components: main universe restricted multiverse' \
        'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
        > /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update && apt-get install -y --no-install-recommends --allow-downgrades \
        ca-certificates=20261130ubuntu0.24.04.1 \
        clang-20=1:20.1.2-0ubuntu1~24.04.3 \
        clang-tidy-20=1:20.1.2-0ubuntu1~24.04.3 \
        cmake=3.28.3-1build7 \
        cppcheck=2.13.0-2ubuntu3 \
        curl=8.5.0-2ubuntu10.16 \
        g++-14=14.2.0-4ubuntu2~24.04.1 \
        gcc-14=14.2.0-4ubuntu2~24.04.1 \
        git=1:2.43.0-1ubuntu7.5 \
        libclang-rt-20-dev=1:20.1.2-0ubuntu1~24.04.3 \
        libclang1-20=1:20.1.2-0ubuntu1~24.04.3 \
        llvm-20=1:20.1.2-0ubuntu1~24.04.3 \
        make=4.3-4.1build2 \
        ninja-build=1.11.1-2 \
        python3=3.12.3-0ubuntu2.1 \
        python3-clang-20=1:20.1.2-0ubuntu1~24.04.3 \
        qemu-system-arm=1:8.2.2+ds-0ubuntu1.20 \
        xz-utils=5.6.1+really5.4.5-1ubuntu0.4 \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/clang-20 /usr/local/bin/clang \
    && ln -sf /usr/bin/clang++-20 /usr/local/bin/clang++ \
    && ln -sf /usr/bin/clang-tidy-20 /usr/local/bin/clang-tidy \
    && ln -sf /usr/bin/llvm-cov-20 /usr/local/bin/llvm-cov \
    && ln -sf /usr/bin/llvm-profdata-20 /usr/local/bin/llvm-profdata \
    && ln -sf /usr/bin/llvm-cxxfilt-20 /usr/local/bin/llvm-cxxfilt \
    && ln -sf /usr/bin/gcc-14 /usr/local/bin/gcc \
    && ln -sf /usr/bin/g++-14 /usr/local/bin/g++ \
    && ln -sf /usr/bin/gcov-14 /usr/local/bin/gcov

# Install Arm GNU Toolchain 14.3.Rel1 (GCC 14.3.1 with -fcondition-coverage MC/DC support)
# verified against official Arm SHA-256 digests for both amd64 and arm64.
ARG ARM_GNU_VERSION=14.3.rel1
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) \
        arm_arch="x86_64"; \
        arm_sha256="8f6903f8ceb084d9227b9ef991490413014d991874a1e34074443c2a72b14dbd"; \
        ;; \
      arm64) \
        arm_arch="aarch64"; \
        arm_sha256="2d465847eb1d05f876270494f51034de9ace9abe87a4222d079f3360240184d3"; \
        ;; \
      *) \
        echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; \
        exit 1; \
        ;; \
    esac; \
    tarball="arm-gnu-toolchain-${ARM_GNU_VERSION}-${arm_arch}-arm-none-eabi.tar.xz"; \
    url="https://armkeil.blob.core.windows.net/developer/Files/downloads/gnu/${ARM_GNU_VERSION}/binrel/${tarball}"; \
    curl -fsSL "${url}" -o "/tmp/${tarball}"; \
    echo "${arm_sha256}  /tmp/${tarball}" | sha256sum -c -; \
    mkdir -p /opt/arm-gnu-toolchain; \
    tar -xf "/tmp/${tarball}" -C /opt/arm-gnu-toolchain --strip-components=1; \
    rm -f "/tmp/${tarball}"

ENV PATH="/opt/arm-gnu-toolchain/bin:${PATH}"

COPY . /opt/sfwa-qa
ENV SFWA_QA_ROOT=/opt/sfwa-qa \
    PYTHONPATH=/opt/sfwa-qa

RUN printf '#!/bin/sh\nexec python3 -P -m sfwa_qa "$@"\n' > /usr/local/bin/sfwa-qa \
    && chmod +x /usr/local/bin/sfwa-qa \
    && git config --system --add safe.directory '*' \
    && arm-none-eabi-gcc --version \
    && gcc --version \
    && gcov --version \
    && clang --version \
    && clang-tidy --version \
    && cppcheck --version \
    && qemu-system-arm --version \
    && python3 -c "from sfwa_qa.clang_ast import load_libclang; load_libclang().Index.create()" \
    && sfwa-qa --version

ARG BUILD_CONTEXT_SHA256=unknown
LABEL org.sfwa.qa.build_context_sha256="${BUILD_CONTEXT_SHA256}"

WORKDIR /workspace
ENTRYPOINT ["sfwa-qa"]
CMD ["--help"]
