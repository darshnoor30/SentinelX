ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock \
    && pip uninstall -y setuptools \
    && pip check \
    && useradd --uid 10001 --create-home sentinelx
COPY sentinelx ./sentinelx
USER 10001
EXPOSE 8000
CMD ["uvicorn", "sentinelx.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
