"""Gunicorn settings. Run from the project root:  gunicorn -c deploy/gunicorn.conf.py config.wsgi"""
import multiprocessing
import os

bind = os.environ.get("GUNICORN_BIND", "127.0.0.1:8000")      # only Nginx can reach it
workers = int(os.environ.get("GUNICORN_WORKERS", multiprocessing.cpu_count() * 2 + 1))
timeout = 60
accesslog = "-"
errorlog = "-"
forwarded_allow_ips = "127.0.0.1"                              # trust X-Forwarded-Proto from Nginx only
limit_request_line = 8190
