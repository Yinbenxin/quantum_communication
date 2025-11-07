FROM 10.12.0.78:5000/algorithm_team-release/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ROLE=server \
    SELF_ADDR=0.0.0.0:8901 \
    PEER_ADDR=192.168.77.161:8901 \
    SERVICE_PORT=8900 \
    PEER_SERVICE_PORT=8900 \
    KEY_LEN=128 \
    DB_HOST=10.99.205.9 \
    DB_PORT=3306 \
    DB_USER=root \
    DB_PASSWORD=Root@123 \
    DB_NAME=quantum_key

WORKDIR /workspace

# Build from repo root so that application code is available at /workspace
COPY . .

# Install dependencies (prefer requirements.txt; fallback to request.txt if present)
RUN if [ -f requirements.txt ]; then \
      pip install --no-cache-dir --prefer-binary -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple; \
    elif [ -f request.txt ]; then \
      pip install --no-cache-dir --prefer-binary -r request.txt -i https://pypi.tuna.tsinghua.edu.cn/simple; \
    fi

EXPOSE 8900 8901

CMD ["python", "app/server.py"]