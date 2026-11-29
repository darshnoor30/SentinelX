ARG PYTHON_IMAGE=python:3.12-alpine3.23
FROM ${PYTHON_IMAGE} AS runtime
RUN apk upgrade --no-cache && adduser -D -u 10001 sentinelx
WORKDIR /app
COPY requirements-runtime.lock .
RUN pip install --no-cache-dir -r requirements-runtime.lock && pip check
COPY sentinelx ./sentinelx
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
USER 10001
EXPOSE 8000
CMD ["uvicorn", "sentinelx.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]

FROM runtime AS test
USER root
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock && pip check
COPY tests ./tests
USER 10001
CMD ["python", "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider"]

FROM runtime AS final
USER root
# Package installation belongs to build/test stages, not the deployed API.
RUN python -m pip uninstall -y pip && rm -rf /usr/local/lib/python3.12/ensurepip
USER 10001
