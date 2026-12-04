FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCHOOL_COMMAND_ENV=production \
    HOST=0.0.0.0 \
    COOKIE_SECURE=true \
    SCHOOL_COMMAND_DATABASE=/data/school_command.sqlite3

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --disable-pip-version-check --no-cache-dir -r requirements.txt

COPY app.py demo_data.py email_enrollment.py google_signin.py password_reset.py ./
COPY static ./static

RUN mkdir -p /data && chmod 700 /data

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:' + (__import__('os').environ.get('PORT', '8000')) + '/health', timeout=3)" || exit 1

CMD ["python", "app.py", "serve"]
