FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m portal && mkdir -p /data && chown portal /data
COPY app.py backup.py ./
COPY templates ./templates
COPY static ./static
USER portal
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=4)"
CMD ["gunicorn","-w","2","--threads","4","-b","0.0.0.0:8000","--timeout","120","--forwarded-allow-ips","*","--access-logfile","-","app:app"]
