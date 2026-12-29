FROM python:3.12-slim

LABEL org.opencontainers.image.title="torreon" \
      org.opencontainers.image.description="Passive security posture assessment for web domains" \
      org.opencontainers.image.licenses="MIT"

RUN useradd --create-home --uid 10001 torreon
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && rm -rf /root/.cache

USER torreon
ENTRYPOINT ["torreon"]
CMD ["--help"]
