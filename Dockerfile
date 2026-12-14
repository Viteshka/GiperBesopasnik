FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir semgrep==1.186.0 \
    && semgrep --disable-version-check --version
COPY main.py sast.py dast.py report.py github_repo.py semgrep_adapter.py llm.py list_models.py web_app.py planner.py ./
COPY web/ ./web/
COPY zap_report.py ./
COPY examples/ ./examples/
RUN useradd --create-home scanner
USER scanner
EXPOSE 8000
CMD ["python", "web_app.py", "--host", "0.0.0.0"]
