FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV DEBIAN_FRONTEND=noninteractive

# System dependencies for eBPF, RocksDB, crypto, and ML
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    librocksdb-dev \
    libsnappy-dev \
    liblz4-dev \
    libffi-dev \
    libssl-dev \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Create data directories
RUN mkdir -p /data/chunks /data/dag /data/rocksdb /protected

EXPOSE 8000

CMD ["daphne", "-b", "0.0.0.0", "-p", "8000", "vaultshield.asgi:application"]
