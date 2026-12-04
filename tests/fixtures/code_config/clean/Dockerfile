FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928 AS builder
ARG APP_VERSION=1.0.0
WORKDIR /build
COPY pyproject.toml /build/

FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=builder /build/pyproject.toml /app/pyproject.toml
USER 65532:65532
CMD ["python", "-V"]
