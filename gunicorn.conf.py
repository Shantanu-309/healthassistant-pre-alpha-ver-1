# Production server settings. Gunicorn reads this file automatically, including Azure App Service's
# default start command ("gunicorn --bind=0.0.0.0 --timeout 600 app:app").
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
wsgi_app = "app:app"

# One process with many threads: AI provider health, cooldowns and rate limits live in memory and must be
# shared by every request. Requests mostly wait on AI providers, so threads are what matter for capacity.
workers = 1
threads = 32
worker_class = "gthread"

# Longest AI chain (reading a PDF) is about 2 minutes; leave headroom before Gunicorn kills a request.
timeout = 180
graceful_timeout = 30
keepalive = 5

accesslog = "-"
errorlog = "-"
loglevel = "info"
