FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[server]"
ENV CX_ENGINE_HOME=/data
VOLUME /data
EXPOSE 8787
HEALTHCHECK CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8787/healthz')"
CMD ["cx", "serve", "--host", "0.0.0.0", "--port", "8787"]
