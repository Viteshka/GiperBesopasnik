FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY main.py sast.py dast.py report.py github_repo.py semgrep_adapter.py llm.py list_models.py web_app.py planner.py ./
COPY web/ ./web/
COPY examples/ ./examples/
RUN useradd --create-home scanner
USER scanner
EXPOSE 8000
CMD ["python", "web_app.py", "--host", "0.0.0.0", "--port", "8000"]
