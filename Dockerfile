FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY agentgate agentgate
COPY dashboard dashboard
COPY policies policies
COPY benchmark benchmark
COPY results/tuning.json results/tuning.json
COPY results/sim/summary.json results/sim/summary.json
COPY results/qwen3-4b/summary.json results/qwen3-4b/summary.json
# Editable install: the server finds dashboard/, policies/ and benchmark/ next to the package.
RUN pip install --no-cache-dir -e . && useradd -u 10001 -m agentgate && mkdir /data && chown agentgate /data
USER agentgate
ENV AGENTGATE_DATA_DIR=/data AGENTGATE_HOST=0.0.0.0 PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8765
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8765/readyz', timeout=2)"
CMD ["agentgate", "serve", "--production"]
