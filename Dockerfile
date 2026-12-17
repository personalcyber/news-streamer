FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ffmpeg tzdata intel-media-va-driver-non-free vainfo \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY news_streamer.py .
ENV NEWS_STREAMER_DIR=/recordings NEWS_STREAMER_CONFIG=/config
VOLUME ["/recordings", "/config"]
EXPOSE 8787
HEALTHCHECK --interval=60s --timeout=10s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8787/')"
CMD ["python", "-u", "news_streamer.py", "serve"]
