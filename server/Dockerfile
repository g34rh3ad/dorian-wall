# Build stage for liboqs
FROM python:3.11-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build git libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Build liboqs
WORKDIR /opt
RUN git clone --branch 0.11.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git \
    && cd liboqs \
    && mkdir build && cd build \
    && cmake -GNinja -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON .. \
    && ninja \
    && ninja install

# Build liboqs-python
RUN git clone --branch 0.11.0 --depth 1 https://github.com/open-quantum-safe/liboqs-python.git \
    && cd liboqs-python \
    && pip wheel --no-deps -w /wheels .

# Final stage
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Copy liboqs from builder
COPY --from=builder /usr/local/lib /usr/local/lib
COPY --from=builder /usr/local/include /usr/local/include
RUN ldconfig

# Install Python packages
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir /wheels/*.whl && \
    pip install --no-cache-dir -r requirements.txt

# App user
RUN useradd -m -u 1000 app
USER app
WORKDIR /app

# Copy source
COPY --chown=app:app server/ ./server/
COPY --chown=app:app kms/ ./kms/
COPY --chown=app:app scripts/ ./scripts/
COPY --chown=app:app static/ ./static/

# Directories
RUN mkdir -p /app/server/certs /data/storage /data/certs /home/app/.local/share/quantum-auth-kms

ENV PYTHONPATH=/app
ENV PATH="/home/app/.local/bin:${PATH}"

EXPOSE 8443

CMD ["python", "-m", "server.main"]
